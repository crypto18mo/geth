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

package types

import (
	"bytes"
	"reflect"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/rlp"
)

//go:generate go run github.com/fjl/gencodec -type Withdrawal -field-override withdrawalMarshaling -out gen_withdrawal_json.go
//go:generate go run ../../rlp/rlpgen -type Withdrawal -out gen_withdrawal_rlp.go

// Withdrawal represents a validator withdrawal from the consensus layer.
// 提款结构
type Withdrawal struct {
	// 一个提款记录在信标链唯一的id
	Index uint64 `json:"index"` // monotonically increasing identifier issued by consensus layer
	// 这是验证者的id，是验证者的唯一标识符
	// 如果观察etherscan的话，会发现这个index是依次递增的，这是因为在协议层有一个从小到大按顺序寻找可提款Validator的机制
	// 相关的文章可以看这一篇：https://www.ethereum.cn/Eth2/understanding-withdrawals
	// https://etherscan.io/txsBeaconWithdrawal?block=21568423 这个区块中，就没有1534639，因为他不需要提款
	// 所以，提款或者退出质押，并不是马上就能够执行的，是需要等待的，现在12秒出一个区块，那么一小时能处理4800笔提款
	// 之所以这样设计，可以防止网络拥堵，也可以防止退出质押的挤兑
	Validator uint64 `json:"validatorIndex"` // index of validator associated with withdrawal
	// 提款的接收地址，很多验证者可能会使用同一个地址来收款
	Address common.Address `json:"address"` // target address for withdrawn ether
	// 提款金额
	Amount uint64 `json:"amount"` // value of withdrawal in Gwei
}

// field type overrides for gencodec
type withdrawalMarshaling struct {
	Index     hexutil.Uint64
	Validator hexutil.Uint64
	Amount    hexutil.Uint64
}

// Withdrawals implements DerivableList for withdrawals.
type Withdrawals []*Withdrawal

// Len returns the length of s.
func (s Withdrawals) Len() int { return len(s) }

var withdrawalSize = int(reflect.TypeOf(Withdrawal{}).Size())

func (s Withdrawals) Size() int {
	return withdrawalSize * len(s)
}

// EncodeIndex encodes the i'th withdrawal to w. Note that this does not check for errors
// because we assume that *Withdrawal will only ever contain valid withdrawals that were either
// constructed by decoding or via public API in this package.
func (s Withdrawals) EncodeIndex(i int, w *bytes.Buffer) {
	rlp.Encode(w, s[i])
}
