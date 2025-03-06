// Copyright 2022 The go-ethereum Authors
// This file is part of the go-ethereum library.
//
// The go-ethereum library is free software: you can redistribute it and/or modify
// it under the terms of the GNU Lesser General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// The go-ethereum library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public License
// along with the go-ethereum library. If not, see <http://www.gnu.org/licenses/>.

package native

import (
	"bytes"
	"encoding/json"
	"math/big"
	"sync/atomic"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/core/vm"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/eth/tracers"
	"github.com/ethereum/go-ethereum/eth/tracers/internal"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/params"
)

//go:generate go run github.com/fjl/gencodec -type account -field-override accountMarshaling -out gen_account_json.go

// 在Geth启动的时候，会执行init方法，此时，就把当前这个Tracer注册上去，这样，用户在通过JSON RPC就可以调用这个tracer了
// 类似于debug.traceTransaction("0x交易哈希", {tracer: "prestateTracer"})，这个字符串就是注册时候填入的那个字符串
// Geth会调用newPrestateTracer方法来创建这个Tracer的实例
// 这里说一下Tracer的核心，Tracer就是在交易的生命周期内，通过Geth提供的回调方法，根据需求，在回调方法被执行的时候
// 搜集自己需要的信息，并最终以JSON的格式将信息返回，供开发者使用
func init() {
	tracers.DefaultDirectory.Register("prestateTracer", newPrestateTracer, false)
}

// 一个map结构，key是地址类型，值是account类型的指针
// 这个结构用来保存账户的状态信息
type stateMap = map[common.Address]*account

// 这里就是以太坊账户的结构
type account struct {
	Balance *big.Int                    `json:"balance,omitempty"`
	Code    []byte                      `json:"code,omitempty"`
	Nonce   uint64                      `json:"nonce,omitempty"`
	Storage map[common.Hash]common.Hash `json:"storage,omitempty"`
	empty   bool
}

// 判断一个账户是否存在
func (a *account) exists() bool {
	return a.Nonce > 0 || len(a.Code) > 0 || len(a.Storage) > 0 || (a.Balance != nil && a.Balance.Sign() != 0)
}

// 序列化对象用的
type accountMarshaling struct {
	Balance *hexutil.Big
	Code    hexutil.Bytes
}

// 这是这个文件的主角，这个Tracer主要用来监控交易前后账户所发生的变化
// 并且可以只返回发生变化的账户，并且记录了是否中断，及其原因
// 以及记录交易过程中被创建和删除的合约
// 以上的这些内容，都会通过GetResult方法被JSON格式返回，供开发者分析
// 本质上，我们就是在向Tracer中填充我们需要的信息。
// 所以，当我们确定需要哪些信息之后，我们就可以开发自己的Tracer，流程是：
//  1. 确定需求
//  2. 为Tracer添加对应的字段
//  3. 在对应的回调方法中，比如onTxStart, onOpcode等回调方法中实现搜集信息的逻辑，更新Tracer实例
//  4. 在GetResult()中返回信息，GetResult方法是Tracer类中存在的，实现即可
type prestateTracer struct {
	// 交易的执行上下文
	env *tracing.VMContext
	// 交易前的账户状态
	pre stateMap
	// 交易后的账户状态
	post stateMap
	// 合约地址
	to common.Address
	// 配置项
	config    prestateTracerConfig
	interrupt atomic.Bool // Atomic flag to signal execution interruption
	reason    error       // Textual reason for the interruption
	// 记录交易中被创建的合约
	created map[common.Address]bool
	// 记录交易中被删除的合约
	deleted map[common.Address]bool
}

type prestateTracerConfig struct {
	// 如果为true，只返回变化的账户
	DiffMode bool `json:"diffMode"` // If true, this tracer will return state modifications
	// 不关心code的变化
	DisableCode bool `json:"disableCode"` // If true, this tracer will not return the contract code
	// 不关心storage的变化
	DisableStorage bool `json:"disableStorage"` // If true, this tracer will not return the contract storage
}

// PrestateTracer的构造方法，形参是一些配置信息，返回的是带hooks的Tracer
func newPrestateTracer(ctx *tracers.Context, cfg json.RawMessage, chainConfig *params.ChainConfig) (*tracers.Tracer, error) {

	// 配置相关的
	var config prestateTracerConfig
	if err := json.Unmarshal(cfg, &config); err != nil {
		return nil, err
	}

	// 声明一个prestateTracer实例
	// 这里实例里面存储了开发这个Tracer的人员所感兴趣的所有信息
	// 当把这个结构的实例返回之后，也就完成了Tracer的工作
	t := &prestateTracer{
		pre:     stateMap{},
		post:    stateMap{},
		config:  config,
		created: make(map[common.Address]bool),
		deleted: make(map[common.Address]bool),
	}

	// 返回一个Tracer实例，这个结构里面包含Hooks，和getResult和Stop方法
	// Hooks就是规定的一些回调方法，把需要的实现好，然后在这里赋值即可
	return &tracers.Tracer{
		Hooks: &tracing.Hooks{
			OnTxStart: t.OnTxStart,
			OnTxEnd:   t.OnTxEnd,
			OnOpcode:  t.OnOpcode,
		},
		GetResult: t.GetResult,
		Stop:      t.Stop,
	}, nil
}

// OnOpcode implements the EVMLogger interface to trace a single step of VM execution.
// 这个方法会在EVM执行每一条opcode的时候回调，并且通过形参传递信息
// pc是当前计数器，表明当前执行的位置，opcode是操作码，gas是当前剩余的gas，cost是当前指令的gas消耗，scope是当前操作的上下文，包括stack,memory什么的
// TODO rData是调用返回的数据，这个需要再研究一下
// depth是调用深度
func (t *prestateTracer) OnOpcode(pc uint64, opcode byte, gas, cost uint64, scope tracing.OpContext, rData []byte, depth int, err error) {
	if err != nil {
		return
	}
	// Skip if tracing was interrupted
	if t.interrupt.Load() {
		return
	}
	// 获取opcode
	op := vm.OpCode(opcode)
	// 获取当前的栈
	stackData := scope.StackData()
	// 计算栈的深度
	stackLen := len(stackData)
	// 获取执行当前指令的地址
	caller := scope.Address()
	switch {

	// 如果当前的操作码是SLOAD或者SSTORE，也就是读取和存储操作，
	case stackLen >= 1 && (op == vm.SLOAD || op == vm.SSTORE):
		// 获取存储键
		slot := common.Hash(stackData[stackLen-1].Bytes32())
		// 将这个slot保存到prestate中，完成记录工作
		t.lookupStorage(caller, slot)

	// 如果当前的操作码是如下几种，就把相关的地址记录
	case stackLen >= 1 && (op == vm.EXTCODECOPY || op == vm.EXTCODEHASH || op == vm.EXTCODESIZE || op == vm.BALANCE || op == vm.SELFDESTRUCT):
		addr := common.Address(stackData[stackLen-1].Bytes20())
		t.lookupAccount(addr)
		if op == vm.SELFDESTRUCT {
			t.deleted[caller] = true
		}

	// 记录to地址
	case stackLen >= 5 && (op == vm.DELEGATECALL || op == vm.CALL || op == vm.STATICCALL || op == vm.CALLCODE):
		addr := common.Address(stackData[stackLen-2].Bytes20())
		t.lookupAccount(addr)

	// 记录create地址
	case op == vm.CREATE:
		nonce := t.env.StateDB.GetNonce(caller)
		addr := crypto.CreateAddress(caller, nonce)
		t.lookupAccount(addr)
		t.created[addr] = true

	// 记录create2地址
	case stackLen >= 4 && op == vm.CREATE2:
		offset := stackData[stackLen-2]
		size := stackData[stackLen-3]
		init, err := internal.GetMemoryCopyPadded(scope.MemoryData(), int64(offset.Uint64()), int64(size.Uint64()))
		if err != nil {
			log.Warn("failed to copy CREATE2 input", "err", err, "tracer", "prestateTracer", "offset", offset, "size", size)
			return
		}
		inithash := crypto.Keccak256(init)
		salt := stackData[stackLen-4]
		addr := crypto.CreateAddress2(caller, salt.Bytes32(), inithash)
		t.lookupAccount(addr)
		t.created[addr] = true
	}
}

func (t *prestateTracer) OnTxStart(env *tracing.VMContext, tx *types.Transaction, from common.Address) {
	t.env = env
	if tx.To() == nil {
		t.to = crypto.CreateAddress(from, env.StateDB.GetNonce(from))
		t.created[t.to] = true
	} else {
		t.to = *tx.To()
	}

	t.lookupAccount(from)
	t.lookupAccount(t.to)
	t.lookupAccount(env.Coinbase)

	// Add accounts with authorizations to the prestate before they get applied.
	for _, auth := range tx.SetCodeAuthorizations() {
		addr, err := auth.Authority()
		if err != nil {
			continue
		}
		t.lookupAccount(addr)
	}
}

func (t *prestateTracer) OnTxEnd(receipt *types.Receipt, err error) {
	if err != nil {
		return
	}
	if t.config.DiffMode {
		t.processDiffState()
	}
	// the new created contracts' prestate were empty, so delete them
	for a := range t.created {
		// the created contract maybe exists in statedb before the creating tx
		if s := t.pre[a]; s != nil && s.empty {
			delete(t.pre, a)
		}
	}
}

// GetResult returns the json-encoded nested list of call traces, and any
// error arising from the encoding or forceful termination (via `Stop`).
func (t *prestateTracer) GetResult() (json.RawMessage, error) {
	var res []byte
	var err error
	if t.config.DiffMode {
		res, err = json.Marshal(struct {
			Post stateMap `json:"post"`
			Pre  stateMap `json:"pre"`
		}{t.post, t.pre})
	} else {
		res, err = json.Marshal(t.pre)
	}
	if err != nil {
		return nil, err
	}
	return json.RawMessage(res), t.reason
}

// Stop terminates execution of the tracer at the first opportune moment.
func (t *prestateTracer) Stop(err error) {
	t.reason = err
	t.interrupt.Store(true)
}

func (t *prestateTracer) processDiffState() {
	for addr, state := range t.pre {
		// The deleted account's state is pruned from `post` but kept in `pre`
		if _, ok := t.deleted[addr]; ok {
			continue
		}
		modified := false
		postAccount := &account{Storage: make(map[common.Hash]common.Hash)}
		newBalance := t.env.StateDB.GetBalance(addr).ToBig()
		newNonce := t.env.StateDB.GetNonce(addr)

		if newBalance.Cmp(t.pre[addr].Balance) != 0 {
			modified = true
			postAccount.Balance = newBalance
		}
		if newNonce != t.pre[addr].Nonce {
			modified = true
			postAccount.Nonce = newNonce
		}
		if !t.config.DisableCode {
			newCode := t.env.StateDB.GetCode(addr)
			if !bytes.Equal(newCode, t.pre[addr].Code) {
				modified = true
				postAccount.Code = newCode
			}
		}

		if !t.config.DisableStorage {
			for key, val := range state.Storage {
				// don't include the empty slot
				if val == (common.Hash{}) {
					delete(t.pre[addr].Storage, key)
				}

				newVal := t.env.StateDB.GetState(addr, key)
				if val == newVal {
					// Omit unchanged slots
					delete(t.pre[addr].Storage, key)
				} else {
					modified = true
					if newVal != (common.Hash{}) {
						postAccount.Storage[key] = newVal
					}
				}
			}
		}

		if modified {
			t.post[addr] = postAccount
		} else {
			// if state is not modified, then no need to include into the pre state
			delete(t.pre, addr)
		}
	}
}

// lookupAccount fetches details of an account and adds it to the prestate
// if it doesn't exist there.
func (t *prestateTracer) lookupAccount(addr common.Address) {
	if _, ok := t.pre[addr]; ok {
		return
	}

	acc := &account{
		Balance: t.env.StateDB.GetBalance(addr).ToBig(),
		Nonce:   t.env.StateDB.GetNonce(addr),
		Code:    t.env.StateDB.GetCode(addr),
	}
	if !acc.exists() {
		acc.empty = true
	}
	// The code must be fetched first for the emptiness check.
	if t.config.DisableCode {
		acc.Code = nil
	}
	if !t.config.DisableStorage {
		acc.Storage = make(map[common.Hash]common.Hash)
	}
	t.pre[addr] = acc
}

// lookupStorage fetches the requested storage slot and adds
// it to the prestate of the given contract. It assumes `lookupAccount`
// has been performed on the contract before.
func (t *prestateTracer) lookupStorage(addr common.Address, key common.Hash) {
	if t.config.DisableStorage {
		return
	}
	if _, ok := t.pre[addr].Storage[key]; ok {
		return
	}
	t.pre[addr].Storage[key] = t.env.StateDB.GetState(addr, key)
}
