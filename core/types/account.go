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

// 在序列化/反序列化的时候，将字段变成更容易被JSON处理的格式
type accountMarshaling struct {
	// 将code变成十六进制字符串，这样方便存储和传输
	// 在转换之前，[]byte是一组字节，类似于[]byte{0x60,0x80,0x60,0x40,0x52,...}
	// 转换之后，类似于"0x6080604052348015600f57600080fd5b"，更直观了
	Code hexutil.Bytes
	// big.Int有两种表示方式，一种是十进制，另一种是十六进制，带0x，
	// 在转换为math.HexOrDecimal256的时候，根据是否带0x来决定转成哪种格式
	Balance *math.HexOrDecimal256
	Nonce   math.HexOrDecimal64
	// 将Hash类型转换为storageJSON，storageJSON底层也是Hash，不过支持数据
	// 位数少于64位的时候补零。之所以会出现补零的情况，是因为在序列化的时候，
	// 有时候数值比较小，所以用32个字节的时候，前面很多零，为了节约空间，
	// 把这些零去掉了。在反序列化为Hash实例的时候，需要完整的32字节，所以把零加回来
	Storage    map[storageJSON]storageJSON
	PrivateKey hexutil.Bytes
}

// storageJSON represents a 256 bit byte array, but allows less than 256 bits when
// unmarshalling from hex.
type storageJSON common.Hash

// 反序列化为storageJSON类型，检查字节数组，然后解码之后，如果需要补零的话，就补零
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

// 将storageJSON序列化为适合JSON的字节数组，去掉了没有使用的0
func (h storageJSON) MarshalText() ([]byte, error) {
	return hexutil.Bytes(h[:]).MarshalText()
}

// GenesisAlloc specifies the initial state of a genesis block.
// 这个结构是特别定义的表示设置好的账号，这些账号会被添加到创世区块上
type GenesisAlloc map[common.Address]Account

func (ga *GenesisAlloc) UnmarshalJSON(data []byte) error {
	// 生成一个临时map
	m := make(map[common.UnprefixedAddress]Account)
	// 将数据解析到临时map中
	if err := json.Unmarshal(data, &m); err != nil {
		return err
	}
	// 将传入的GenesisAlloc指针指向一个新生成的GenesisAlloc实例上
	*ga = make(GenesisAlloc)
	for addr, a := range m {
		// 将临时map中的每一项都取出来，key变成地址类型，
		// 然后把key和value都复制给ga
		// 从这里就可以看出来，这一步就是把一些预设好的账号更新到这个ga上
		// 这个ga就构成了这个链在一开始的时候的帐号状态
		// 从状态树的角度上来说，这是直接赋值的，算是初始化，创世区块的
		// 状态树的根哈希也是在这个基础上计算出来的
		// 这里更新一下，Account类型需要转换成StateAccount类型之后，
		// 再存储到状态树中
		(*ga)[common.Address(addr)] = a
	}
	return nil
}
