// Copyright 2021 The go-ethereum Authors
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

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/holiman/uint256"
)

//go:generate go run ../../rlp/rlpgen -type StateAccount -out gen_account_rlp.go

// StateAccount is the Ethereum consensus representation of accounts.
// These objects are stored in the main account trie.
// 这个结构是以太坊的账户真正存储在状态树中的内容，而Account类型只是为了创世区块的预设账户
// 创世区块的Account类型会转换为StateAccount，然后存储到状态树上，作为共识，这里只保存了
// storage的根哈希值和代码的哈希值
type StateAccount struct {
	Nonce   uint64
	Balance *uint256.Int
	Root    common.Hash // merkle root of the storage trie
	// 这里思考一个问题，就是既然是代码的哈希值，那为什么不用common.Hash，而是要用[]byte？
	// 而上面的storage的Root也是哈希值，而是要用common.Hash？
	// 这是出于节省空间和格式一致的考虑，如果是EOA账户，那么[]byte就是nil，但如果是Hash类型，
	// 即使EOA账户没有code，这个CodeHash也要强制占用32个字节，所以使用Hash类型浪费了资源
	// 但是上面的Root却使用了Hash类型，这是为了数据一致性的考虑，在以太坊中，所有的Merkle树的
	// 哈希值都用Hash类型，为了保持数据格式一致，所以Root也使用了Hash类型，因为CodeHash没有
	// 格式统一的限制，所以使用了[]byte。
	// 这里拓展一下，对于固定的数组，如果长度比较小的，那么就分配到栈内存上，比如[32]byte，
	// 这样访问速度快，但如果数组长度很大，或者被传递到其他函数的时候，会逃逸到堆内存上
	// 可以看出来，栈内存是很宝贵的，不希望被占用太大，而且也希望运行完局部方法就立刻清空
	// 这里再拓展一下，关于一个变量是否会从栈内存逃逸到堆内存，也就是逃逸分析，这个问题的核心
	// 就是声明在局部的这个变量的指针有没有在这个方法执行结束之后又跑了这个局部方法之外了，
	// 如果跑到局部方法之外了，那么这个方法由于是声明在局部，比如基础类型，就会声明在栈内存上，
	// 那方法执行完之后，栈内存的数据被销毁，就会引起悬垂指针，所以此时，就要逃逸到堆内存上，
	// 抓住这个本质，就可以判断好是否需要从栈内存逃逸到堆内存
	CodeHash []byte
}

// NewEmptyStateAccount constructs an empty state account.
// 声明一个全新的空账户
// 当转账给一个全新的账户，或者创建了合约账户，或者在创世区块预设空账户，
// 这些账户在状态树中是没有的，此时就可以创建空账户
func NewEmptyStateAccount() *StateAccount {
	return &StateAccount{
		// 凡是new出来的，返回的都是指针，因为基础值类型是不需要new的，而new出来的实例
		// 就是为了修改的，所以返回这个实例的指针
		Balance:  new(uint256.Int),
		Root:     EmptyRootHash,
		CodeHash: EmptyCodeHash.Bytes(),
	}
}

// Copy returns a deep-copied state account object.
// 对一个账户进行深拷贝
func (acct *StateAccount) Copy() *StateAccount {
	var balance *uint256.Int
	if acct.Balance != nil {
		balance = new(uint256.Int).Set(acct.Balance)
	}
	return &StateAccount{
		Nonce:    acct.Nonce,
		Balance:  balance,
		Root:     acct.Root,
		CodeHash: common.CopyBytes(acct.CodeHash),
	}
}

// SlimAccount is a modified version of an Account, where the root is replaced
// with a byte slice. This format can be used to represent full-consensus format
// or slim format which replaces the empty root and code hash as nil byte slice.
// 这是Account的精简版本，Root的类型从固定32个字节的Hash类型变成了动态的[]byte，省空间
type SlimAccount struct {
	Nonce    uint64
	Balance  *uint256.Int
	Root     []byte // Nil if root equals to types.EmptyRootHash
	CodeHash []byte // Nil if hash equals to types.EmptyCodeHash
}

// SlimAccountRLP encodes the state account in 'slim RLP' format.
// 将StateAccount转换成精简版本，然后RLP编码，这么做便于存储和传输
func SlimAccountRLP(account StateAccount) []byte {
	slim := SlimAccount{
		Nonce:   account.Nonce,
		Balance: account.Balance,
	}
	// 如果存在storage，那么就变成字节数组，复制过来
	// 如果没有storage，那么就是nil，节省空间
	if account.Root != EmptyRootHash {
		// 这里account.Root[:]的写法是将一个固定长度的数组转换成一个[]bytes
		// 这里拓展一下Go语言的切片，切片其实是基于数组的一种更灵活的数据结构
		// 包括长度和容量，容量就是切片底层的数组的长度，而长度就是当前切片中
		// 数据的长度，切片在超过容量的时候是可以扩容的，所以可以做到动态长度
		slim.Root = account.Root[:]
	}
	if !bytes.Equal(account.CodeHash, EmptyCodeHash[:]) {
		slim.CodeHash = account.CodeHash
	}
	// 进行RLP编码
	data, err := rlp.EncodeToBytes(slim)
	if err != nil {
		panic(err)
	}
	return data
}

// FullAccount decodes the data on the 'slim RLP' format and returns
// the consensus format account.
// 将编码反序列化为StateAccount类型，因为是通过SlimAccount序列化的，
// 所以先反序列化为SlimAccount，再转为StateAccount类型
func FullAccount(data []byte) (*StateAccount, error) {
	var slim SlimAccount
	if err := rlp.DecodeBytes(data, &slim); err != nil {
		return nil, err
	}
	var account StateAccount
	account.Nonce, account.Balance = slim.Nonce, slim.Balance

	// Interpret the storage root and code hash in slim format.
	if len(slim.Root) == 0 {
		account.Root = EmptyRootHash
	} else {
		account.Root = common.BytesToHash(slim.Root)
	}
	if len(slim.CodeHash) == 0 {
		account.CodeHash = EmptyCodeHash[:]
	} else {
		account.CodeHash = slim.CodeHash
	}
	return &account, nil
}

// FullAccountRLP converts data on the 'slim RLP' format into the full RLP-format.
// 将精简版的SlimAccount类型的RLP编码转为StateAccount类型的编码
func FullAccountRLP(data []byte) ([]byte, error) {
	account, err := FullAccount(data)
	if err != nil {
		return nil, err
	}
	return rlp.EncodeToBytes(account)
}
