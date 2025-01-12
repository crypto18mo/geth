// Copyright 2024 The go-ethereum Authors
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

package types

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/common/math"
)

//go:generate go run github.com/fjl/gencodec -type Account -field-override accountMarshaling -out gen_account.go

// Account represents an Ethereum account and its attached data.
// This type is used to specify accounts in the genesis block state, and
// is also useful for JSON encoding/decoding of accounts.
// 以太坊的账户类型，其实很简单，就是EOA账户有一个余额和防止重放攻击的Nonce，合约账户多一个代码和存储
type Account struct {
	// 合约账户中智能合约的字节码。json标签中的omitempty表示如果该值为零，则生成的JSON忽略此字段
	// 如果没有这个字段，那么即使为零值，JSON也会生成这个字段。这个零值就是变量默认值，初始化值
	Code []byte `json:"code,omitempty"`
	// Storage是智能合约中那个storage，可以简单理解成一个超级数组，然后slot对应值
	// map[common.Hash]common.Hash是Go语言中的map，中括号里面是key的类型，右边是值类型
	// 其实本质上，storage是由MPT实现的，Merkle Patricia Trie，这个结构支持快速的插入，查询，
	// 并且当节点的值发生变化的时候，根哈希也一定变化，下面这个视频完整的描述了MPT是如何被设计出来的：
	// https://www.bilibili.com/video/BV1Vt411X7JF/?p=16&share_source=copy_web&vd_source=df3799c6f2b9ee0208ee286c291041ee
	Storage map[common.Hash]common.Hash `json:"storage,omitempty"`
	// 账户余额，单位是Wei，数字太大，所以用*big.Int
	Balance *big.Int `json:"balance" gencodec:"required"`
	// 对于EOA来说，是交易次数，防止重放攻击，对于合约账户，是合约的创建次数
	// 合约账户创建合约之后需要增加Nonce，主要是为了防止使用CREATE的时候，生成的合约地址相同，
	// 因为使用CREATE的时候，合约地址就是依赖于发送者地址和nonce来计算的
	Nonce uint64 `json:"nonce,omitempty"`

	// used in tests
	PrivateKey []byte `json:"secretKey,omitempty"`
}

type accountMarshaling struct {
	Code       hexutil.Bytes
	Balance    *math.HexOrDecimal256
	Nonce      math.HexOrDecimal64
	Storage    map[storageJSON]storageJSON
	PrivateKey hexutil.Bytes
}

// storageJSON represents a 256 bit byte array, but allows less than 256 bits when
// unmarshalling from hex.
type storageJSON common.Hash

func (h *storageJSON) UnmarshalText(text []byte) error {
	text = bytes.TrimPrefix(text, []byte("0x"))
	if len(text) > 64 {
		return fmt.Errorf("too many hex characters in storage key/value %q", text)
	}
	offset := len(h) - len(text)/2 // pad on the left
	if _, err := hex.Decode(h[offset:], text); err != nil {
		return fmt.Errorf("invalid hex storage key/value %q", text)
	}
	return nil
}

func (h storageJSON) MarshalText() ([]byte, error) {
	return hexutil.Bytes(h[:]).MarshalText()
}

// GenesisAlloc specifies the initial state of a genesis block.
type GenesisAlloc map[common.Address]Account

func (ga *GenesisAlloc) UnmarshalJSON(data []byte) error {
	m := make(map[common.UnprefixedAddress]Account)
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	*ga = make(GenesisAlloc)
	for addr, a := range m {
		(*ga)[common.Address(addr)] = a
	}
	return nil
}
