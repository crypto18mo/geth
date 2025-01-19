// Copyright 2014 The go-ethereum Authors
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

// Package state provides a caching layer atop the Ethereum state trie.
package state

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/rawdb"
	"github.com/ethereum/go-ethereum/core/state/snapshot"
	"github.com/ethereum/go-ethereum/core/stateless"
	"github.com/ethereum/go-ethereum/core/tracing"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/params"
	"github.com/ethereum/go-ethereum/trie"
	"github.com/ethereum/go-ethereum/trie/trienode"
	"github.com/ethereum/go-ethereum/trie/utils"
	"github.com/holiman/uint256"
	"golang.org/x/sync/errgroup"
)

// TriesInMemory represents the number of layers that are kept in RAM.
const TriesInMemory = 128

type mutationType int

const (
	update mutationType = iota
	deletion
)

// 记录交易中账户产生的变更的变更结构
type mutation struct {
	typ     mutationType
	applied bool
}

func (m *mutation) copy() *mutation {
	return &mutation{typ: m.typ, applied: m.applied}
}

// 删除类型的变更
func (m *mutation) isDelete() bool {
	return m.typ == deletion
}

// StateDB structs within the ethereum protocol are used to store anything
// within the merkle trie. StateDBs take care of caching and storing
// nested states. It's the general query interface to retrieve:
//
// * Contracts
// * Accounts
//
// Once the state is committed, tries cached in stateDB (including account
// trie, storage tries) will no longer be functional. A new state instance
// must be created with new root and updated database for accessing post-
// commit states.
// 对于StateDB的理解，我觉得是在处理一个区块的生命周期内，这个StateDB实例会使用一次，而不是每个交易
// 使用一次，在处理一个区块的时候，EVM会不断的一些信息传递给StateDB实例，然后等到整个区块的交易都执行
// 完毕之后，再把StateDB中的变更统一提交到状态树Trie和数据库中
// 在流程上，区块处理开始的时候，会初始化一个新的StateDB实例，然后EVM会执行区块中的交易，然后EVM会
// 在执行交易的时候，通过StateDB实例对账户和合约的状态进行读写，交易结束之后，此时的变更会保存在
// StateDB实例上，等到区块中所有的交易都结束之后，会将StateDB实例上的变更一次提交到状态树和数据库中
// 所以这个StateDB可以理解成底层保存状态的数据库向上层暴露的接口，通过这个接口，我们就可以从数据库
// 读状态和写状态。是上层EVM与底层状态树和数据库（MPT结构）的桥梁。
type StateDB struct {
	// db就是底层数据库，这个Database是底层数据库的接口，到时候传入一个实现了这个接口的类型的实例
	db Database
	// 这个prefetcher，顾名思义，就是提前加载Trie数据，以减少交易执行的时候频繁读硬盘所带来的性能瓶颈
	// 以太坊的状态数据，是存储在MPT结构的数据库中，实现这个数据的数据库，比如LevelDB，是存在硬盘的
	// 那EVM访问硬盘肯定不如访问内存快。交易执行的时候，EVM会先询问这个变量，是否有需要的Trie，如果有，
	// 直接用，没有再去硬盘取。之前提到过的交易类型中的AccessList，就和这个有关系，prefetcher通过
	// AccessList可以精准的加载所需要的账户和storage到内存中
	prefetcher *triePrefetcher
	// 状态树，大名鼎鼎的状态树，他记录了所有账户的状态，所以也叫世界树
	// 这里拓展一下，说一下状态树和数据库的关系，这两者经常被一起提到，他们的关系也是紧密的
	// 可以把数据库看作是最底层，是物理层，将数据通过键值对的形式持久化的保存起来，
	// 而状态树，是形容数据库中的数据的组织方式，是逻辑层，用来组织和管理数据的全局状态，
	// 当我们说状态树的MPT结构保存了整个账户的状态的时候，其实是将保存了账户信息的节点序列化之后
	// 存入到数据库中的，流程是一个账户类型，先取哈希值，这个哈希值作为他在状态树中的路径，他的数据
	// 被打包成一个Trie Node，挂载到状态树上，具体可以看一下这个图：
	// https://fisco-bcos-documentation.readthedocs.io/en/latest/docs/design/storage/mpt.html
	// 下一步是将这个Trie Node保存在物理意义上的数据库中，做法是先对这个Node进行RLP编码，
	// 然后对编码后的数据再取哈希，这个哈希作为数据库的key，存入数据库中
	// 那交易会改变状态树中节点的内容，进而一系列相关的节点都会改变，状态树的根哈希也会变化，
	// 那么这些被修改的节点会再一次的被RLP编码，然后再存入到数据库中
	// 状态树和数据库都在试图表达同一个数据，只不过数据库是是通过键值对方式表达，状态树通过树的结构表达，
	// 所以在代码中，我们也有两种方式去取数据，一种是通过Trie取，另一种是通过数据库，输入key来直接取
	trie Trie
	// 用于读取数据库的接口
	reader Reader

	// originalRoot is the pre-state root, before any changes were made.
	// It will be updated when the Commit is called.
	// 在交易执行之前的状态树的根哈希值，当修改commit之后，这个值就会被更新
	originalRoot common.Hash

	// This map holds 'live' objects, which will get modified while
	// processing a state transition.
	// 和当前交易相关的一些地址所对应的stateObject实例。在交易执行的时候，如果某个地址被首次访问，
	// 那么StateDB会从状态树或者LevelDB去加载这个账户的状态，然后将这个状态封装为stateObject，
	// 也就是之前讨论过的账户“主内”的那个结构。然后把这个stateObject缓存在这个stateObjects中，
	// 通过缓存，可以避免多次从硬盘读取。等到交易结束，就可以把这些被修改过的账户统一更新到数据库
	stateObjects map[common.Address]*stateObject

	// This map holds 'deleted' objects. An object with the same address
	// might also occur in the 'stateObjects' map due to account
	// resurrection. The account value is tracked as the original value
	// before the transition. This map is populated at the transaction
	// boundaries.
	// 记录在交易中被销毁的账户，但是这是一个待清理的垃圾箱，
	// 等到交易commit之后，再真正将状态树中的对应节点删除
	stateObjectsDestruct map[common.Address]*stateObject

	// This map tracks the account mutations that occurred during the
	// transition. Uncommitted mutations belonging to the same account
	// can be merged into a single one which is equivalent from database's
	// perspective. This map is populated at the transaction boundaries.
	// 记录在交易中账户产生的变更
	mutations map[common.Address]*mutation

	// DB error.
	// State objects are used by the consensus core and VM which are
	// unable to deal with database-level errors. Any error that occurs
	// during a database read is memoized here and will eventually be
	// returned by StateDB.Commit. Notably, this error is also shared
	// by all cached state objects in case the database failure occurs
	// when accessing state of accounts.
	// 访问数据库时产生的错误信息
	dbErr error

	// The refund counter, also used by state transitioning.
	// 记录要退还的Gas数量，初始值是0
	refund uint64

	// The tx context and all occurred logs in the scope of transaction.
	// 当前交易的哈希值
	thash common.Hash
	// 当前交易在区块中的index
	txIndex int
	// 一个map结构，key是交易的哈希值，value是这笔交易中的日志切片的指针
	// 在交易执行的时候，如果产生log，就被记录在这里，等到交易结束之后，
	// 这些交易就被打包进区块了。RPC节点提供一个叫做eth_getBlockRecepits的方法，
	// 这个方法返回的数据中就包括这些logs，一些开发者就根据这些logs来判断链上
	// 都发生了什么
	logs map[common.Hash][]*types.Log
	// 日志的数量
	logSize uint

	// Preimages occurred seen by VM in the scope of block.
	// preimages记录了从原始数据的哈希值到原始数据的映射，提供了数据的反查能力
	// 这里简单的再复习一下storage的存储，在EVM中，storage是一个超级数组，
	// 其中保存值的那个位置，是由slot等原始数据经过哈希计算之后得到的，有些时候，
	// 我们需要知道原始数据是什么，但是经由哈希值是无法推出原始数据的，所以，
	// 我们把哈希值所对应的原始数据在这里保存好，等到需要的时候在这里取
	// 我们看call graph中的opcode操作的时候，会经常看到SLOAD和SSTORE,
	// 可以看到通过哈希值确定存储位置的操作
	preimages map[common.Hash][]byte

	// Per-transaction access list
	// 记录访问过的地址和其slot，这是和EIP2930 AccessList交易类型有一些关系的
	// 通过这个list可以知道哪些地址和slot会被访问，便于节点提前加载，节省Gas
	accessList *accessList
	// 记录交易执行的时候访问账户和slot的事件
	accessEvents *AccessEvents

	// Transient storage
	// 在一笔交易执行过程中，会有一些临时数据需要存储，此时就使用这个轻量级的小数据库，
	// 也就是这个transientStorage，在OPCODE中，使用TSTORE和TLOAD来从这里存取，
	// 使用这个的好处是存储在EVM中，而非状态树，所以不影响链上状态，交易结束自动清空
	transientStorage transientStorage

	// Journal of state modifications. This is the backbone of
	// Snapshot and RevertToSnapshot.
	// 状态的更改日志，这个可以用于Snapshot和RevertToSnapshot
	// journal会在交易执行的时候记录所有对区块链状态的修改，便于回滚
	journal *journal

	// State witness if cross validation is needed
	// 状态见证
	witness *stateless.Witness

	// Measurements gathered during execution for debugging purposes
	// 下面的变量是为了性能监控的，记录一些行为的耗时
	AccountReads    time.Duration
	AccountHashes   time.Duration
	AccountUpdates  time.Duration
	AccountCommits  time.Duration
	StorageReads    time.Duration
	StorageUpdates  time.Duration
	StorageCommits  time.Duration
	SnapshotCommits time.Duration
	TrieDBCommits   time.Duration

	// 一些统计信息，统计账户和存储的访问和更新次数
	AccountLoaded  int          // Number of accounts retrieved from the database during the state transition
	AccountUpdated int          // Number of accounts updated during the state transition
	AccountDeleted int          // Number of accounts deleted during the state transition
	StorageLoaded  int          // Number of storage slots retrieved from the database during the state transition
	StorageUpdated atomic.Int64 // Number of storage slots updated during the state transition
	StorageDeleted atomic.Int64 // Number of storage slots deleted during the state transition
}

// New creates a new state from a given trie.
// 根据给定的状态树的根哈希值，恢复状态树，然后返回一个StateDB实例的指针
// 这里拓展一下，思考一个问题，就是为什么仅仅凭借一个根哈希值，就可以恢复整颗状态树？
// 这就要从MPT结构，哈希指针和键值对结构的底层数据库讲起。
// 首先在底层数据库中，键是一个节点内容RLP编码之后，再取哈希的哈希值，而值就是这个节点
// RLP编码之后的数据，Key=Keccak256(RLP(Node))，Value=RLP(Node)
// 这些节点在计算好哈希值之后，这个哈希值就是他们在数据库中的key，这时候就可以往数据库里面存了。
// 这个时候是无关MPT结构的，也就是说，在数据库看来，他并不关心你上层是什么组织结构，
// 他只是键值对存储，给数据库一个key，他把对应的数据给你，其他的和数据库没关系
// 但是，对以太坊来说，只能存取还不够，还需要确保这些数据防篡改，只要改动一点，就会被轻易的发现，
// Merkle树就是做这个的，通过层层取哈希，只要根哈希不变，数据就不变，所以需要用Merkle树
// 将所有存储了账户信息的叶子节点都管理起来，并且，还要满足高效查找等功能，最终以太坊选择
// 使用MPT结构来组织管理所有的节点。MPT是一个16叉64层的多叉树，通过以太坊地址取哈希再转
// 十六进制之后的值去寻址，来找到属于这个地址的叶子节点。注意，这是是通过地址来寻址的。
// 大致流程就是一个字符一层这么找，每一层中告诉你下一层的位置在哪里，一直找到叶子节点。
// 体现防篡改性，也就是Merkle树的地方在于，告诉你下一层的位置，是一个哈希指针，这个哈希值
// 是由下一层的数据来决定的，是下一层节点的RLP编码取哈希，正好这个值就是在数据库中的key。
// 举一个例子，假设在现在区块高度1000的时候，以太坊有10000个账户，那么也就是10000个叶子节点，
// 根据Key=Keccak256(RLP(Node))，Value=RLP(Node)，先把这些叶子节点存在数据库中，现在数据有了，
// 下一步是用这些节点生成MPT树，此时有一万个叶子节点，一万个key，还有一万个地址取哈希转十六进制值，
// 有key就有节点，所以就是把这些key放到MPT的上一层中去，这样在访问到上一层的时候，就知道这些
// 这些节点在哪里了，那如何放？就是根据地址取哈希转十六进制来放，
// 比如当前地址是0xabcd，那往上放，就是放到0xabc这个节点上面去，这是一个分支节点，下面有：
// 0xabc0到0xabcf，一共十六个，0xabcd是他下层的其中一个。分支节点保存了下一层所有的key。
// 处理好之后，分支节点再通过Key=Keccak256(RLP(Node))，Value=RLP(Node)，把自己存入到数据库中，
// 同时，他也有了自己的key，把这个key再往上一层放，以此类推，直到根哈希。这个流程可以参考下图：
// https://fisco-bcos-documentation.readthedocs.io/zh-cn/stable/docs/design/storage/mpt.html
// 那么，回到一开始的问题，凭什么仅仅凭借一个根哈希值，就可以恢复整颗状态树？
// 就是因为可以通过这个根哈希值，在数据库中取到下一层所有的key，然后再通过访问再下一层，获得更深的key，
// 以此类推，就可以恢复整个树。
// 可以发现，一旦一个账户中的数据被改变，那么他的哈希值也就变了，key也就变了，那么在数据库中的位置也就变了
// 一个地址，他的哈希值是一定不变的，所以转换成十六进制的路径也是一定不变的，但是在一层层的寻址过程中，
// 每个节点的哈希值变化了，使得在数据库中，一定指向了另一块区域了，而不是节点之前在的地方了。这里举一个例子
// ，比如通过a712找到了节点，找到之后，把节点中的地址里面的数据做一些修改，修改之后，这个节点要做RLP编码，
// 然后取哈希，得到的这个哈希值其实就是这个新的节点，也就是修改之后的这个节点在数据库中的key，那么，
// 我觉得下一步就是生成一个新的节点，计算出这个节点新的key，把这个节点存入数据库中，然后把这个key，
// 给到上一层，让上一层知道这个节点的位置。此时，旧的节点是没有被指向的，但是并不意味着被删除，
// 一旦删除的话，那么如果想恢复状态树到旧状态的话，就无法恢复了。
// 所以，同一个地址，可以在数据库中根据状态树的不同而有多个叶子节点，也正是因为存在不同的节点，
// 使得可以根据不同的根哈希恢复出不同状态的状态树
// 以太坊处于存储空间和功能性的考量，会有不同类型geth节点，一些节点会删除以前的一些区块数据以节省空间，
// 删除的数据其实就是在数据库中以前区块中指向的那些旧的节点

// 回到这个New方法，这个New方法，我的理解就是读取某一个区块高度的状态，这个stateDB就是这个状态的表达，
// 然后基于这个状态，EVM开始处理新区块中的交易，这期间EVM会对stateDB进行读写操作，
// 处理之后的变更也有这个stateDB来统一处理，更新底层的状态树和数据库，提交到新的区块中
func New(root common.Hash, db Database) (*StateDB, error) {
	// 从数据库返回Trie
	tr, err := db.OpenTrie(root)
	if err != nil {
		return nil, err
	}
	// 读数据库中账户的实例
	reader, err := db.Reader(root)
	if err != nil {
		return nil, err
	}
	sdb := &StateDB{
		db:                   db,
		trie:                 tr,
		originalRoot:         root,
		reader:               reader,
		stateObjects:         make(map[common.Address]*stateObject),
		stateObjectsDestruct: make(map[common.Address]*stateObject),
		mutations:            make(map[common.Address]*mutation),
		logs:                 make(map[common.Hash][]*types.Log),
		preimages:            make(map[common.Hash][]byte),
		journal:              newJournal(),
		accessList:           newAccessList(),
		transientStorage:     newTransientStorage(),
	}
	if db.TrieDB().IsVerkle() {
		sdb.accessEvents = NewAccessEvents(db.PointCache())
	}
	return sdb, nil
}

// StartPrefetcher initializes a new trie prefetcher to pull in nodes from the
// state trie concurrently while the state is mutated so that when we reach the
// commit phase, most of the needed data is already hot.
// 加载预取器
func (s *StateDB) StartPrefetcher(namespace string, witness *stateless.Witness) {
	// Terminate any previously running prefetcher
	s.StopPrefetcher()

	// Enable witness collection if requested
	s.witness = witness

	// With the switch to the Proof-of-Stake consensus algorithm, block production
	// rewards are now handled at the consensus layer. Consequently, a block may
	// have no state transitions if it contains no transactions and no withdrawals.
	// In such cases, the account trie won't be scheduled for prefetching, leading
	// to unnecessary error logs.
	//
	// To prevent this, the account trie is always scheduled for prefetching once
	// the prefetcher is constructed. For more details, see:
	// https://github.com/ethereum/go-ethereum/issues/29880
	s.prefetcher = newTriePrefetcher(s.db, s.originalRoot, namespace, witness == nil)
	if err := s.prefetcher.prefetch(common.Hash{}, s.originalRoot, common.Address{}, nil, nil, false); err != nil {
		log.Error("Failed to prefetch account trie", "root", s.originalRoot, "err", err)
	}
}

// StopPrefetcher terminates a running prefetcher and reports any leftover stats
// from the gathered metrics.
// 停止预取器
func (s *StateDB) StopPrefetcher() {
	if s.prefetcher != nil {
		s.prefetcher.terminate(false)
		s.prefetcher.report()
		s.prefetcher = nil
	}
}

// setError remembers the first non-nil error it is called with.
// 存数据库报错
func (s *StateDB) setError(err error) {
	if s.dbErr == nil {
		s.dbErr = err
	}
}

// Error returns the memorized database failure occurred earlier.
// 读取数据库报错
func (s *StateDB) Error() error {
	return s.dbErr
}

// 添加log
func (s *StateDB) AddLog(log *types.Log) {
	s.journal.logChange(s.thash)

	log.TxHash = s.thash
	log.TxIndex = uint(s.txIndex)
	log.Index = s.logSize
	s.logs[s.thash] = append(s.logs[s.thash], log)
	s.logSize++
}

// GetLogs returns the logs matching the specified transaction hash, and annotates
// them with the given blockNumber and blockHash.
// 根据交易哈希，返回该交易中的Logs，同时为Log添加区块高度和区块哈希
// 这个方法是在区块打包之后才被调用的，一些RPC的方法会调用，比如eth_getLogs
func (s *StateDB) GetLogs(hash common.Hash, blockNumber uint64, blockHash common.Hash) []*types.Log {
	logs := s.logs[hash]
	for _, l := range logs {
		l.BlockNumber = blockNumber
		l.BlockHash = blockHash
	}
	return logs
}

// 返回区块内的所有日志
func (s *StateDB) Logs() []*types.Log {
	var logs []*types.Log
	for _, lgs := range s.logs {
		logs = append(logs, lgs...)
	}
	return logs
}

// AddPreimage records a SHA3 preimage seen by the VM.
// 向preimages中添加原始数据和其哈希值，用于反查
func (s *StateDB) AddPreimage(hash common.Hash, preimage []byte) {
	if _, ok := s.preimages[hash]; !ok {
		s.preimages[hash] = slices.Clone(preimage)
	}
}

// Preimages returns a list of SHA3 preimages that have been submitted.
// 读取preimages
func (s *StateDB) Preimages() map[common.Hash][]byte {
	return s.preimages
}

// AddRefund adds gas to the refund counter
// 增加退款，EVM在执行一些操作的时候，会增加gas返还，比如将一个slot设置为0，
// 这是鼓励节约存储空间
func (s *StateDB) AddRefund(gas uint64) {
	s.journal.refundChange(s.refund)
	s.refund += gas
}

// SubRefund removes gas from the refund counter.
// This method will panic if the refund counter goes below zero
// 减少退款，如果回滚的话，那么就需要把增加的退款再减下去，
// 同时，也为手动调节Refund提供了方法
func (s *StateDB) SubRefund(gas uint64) {
	s.journal.refundChange(s.refund)
	if gas > s.refund {
		panic(fmt.Sprintf("Refund counter below zero (gas: %d > refund: %d)", gas, s.refund))
	}
	s.refund -= gas
}

// Exist reports whether the given account address exists in the state.
// Notably this also returns true for self-destructed accounts.
// 查看指定地址是否存在于stateDB中
// 这里有一个代码和注释冲突的地方，在代码上，如果一个账户进入自毁map，
// 那么就应该返回nil，getStateObject中的代码如下：
//
//	if _, ok := s.stateObjectsDestruct[addr]; ok {
//		return nil
//	}
//
// 但是在这里的注释，说的却是自毁账户也应该返回true
// 这里问了一下以太坊的开发，但是有两个人回答的也不是很统一，不过代码和注释都不需要修改，
// 所以逻辑还根据代码来就可以了
func (s *StateDB) Exist(addr common.Address) bool {
	return s.getStateObject(addr) != nil
}

// Empty returns whether the state object is either non-existent
// or empty according to the EIP161 specification (balance = nonce = code = 0)
// 检查指定地址的状态体是否不存在，或者为空
func (s *StateDB) Empty(addr common.Address) bool {
	so := s.getStateObject(addr)
	return so == nil || so.empty()
}

// GetBalance retrieves the balance from the given address or 0 if object not found
// 获得指定地址的balance，如果账户不存在，就返回U2560类型的零值，这个类型的0比较省内存
func (s *StateDB) GetBalance(addr common.Address) *uint256.Int {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.Balance()
	}
	return common.U2560
}

// GetNonce retrieves the nonce from the given address or 0 if object not found
// 获得指定账户的Nonce值，不存在的账户返回0
func (s *StateDB) GetNonce(addr common.Address) uint64 {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.Nonce()
	}

	return 0
}

// GetStorageRoot retrieves the storage root from the given address or empty
// if object not found.
// 获得指定账户的存储树根哈希
func (s *StateDB) GetStorageRoot(addr common.Address) common.Hash {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.Root()
	}
	return common.Hash{}
}

// TxIndex returns the current transaction index set by SetTxContext.
// 返回当前的交易序号，这个序号是这个交易在区块中的交易序号
func (s *StateDB) TxIndex() int {
	return s.txIndex
}

// 返回指定账户的合约代码
func (s *StateDB) GetCode(addr common.Address) []byte {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		// 如果stateDB正在收集访问证明，那么witness不为nil，
		// 那么就要把代码添加到witness中，这个和stateless有关系
		if s.witness != nil {
			s.witness.AddCode(stateObject.Code())
		}
		return stateObject.Code()
	}
	return nil
}

// 返回指定账户的合约代码的大小
func (s *StateDB) GetCodeSize(addr common.Address) int {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		if s.witness != nil {
			s.witness.AddCode(stateObject.Code())
		}
		return stateObject.CodeSize()
	}
	return 0
}

// 返回指定账户的代码哈希
func (s *StateDB) GetCodeHash(addr common.Address) common.Hash {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return common.BytesToHash(stateObject.CodeHash())
	}
	return common.Hash{}
}

// GetState retrieves the value associated with the specific key.
// 返回指定账户的storage中指定的slot中的值
// RPC的eth_getStorageAt方法，就是通过这个方法获得的值
func (s *StateDB) GetState(addr common.Address, hash common.Hash) common.Hash {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.GetState(hash)
	}
	return common.Hash{}
}

// GetCommittedState retrieves the value associated with the specific key
// without any mutations caused in the current execution.
// 获得还未经过当前交易修改过的指定地址的指定slot的值，注意是未经过当前交易修改过的
// 在GetCommittedState方法中，也会返回pending状态的，也就是同一区块中之前交易修改过的值
func (s *StateDB) GetCommittedState(addr common.Address, hash common.Hash) common.Hash {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.GetCommittedState(hash)
	}
	return common.Hash{}
}

// Database retrieves the low level database supporting the lower level trie ops.
// 返回底层数据库
func (s *StateDB) Database() Database {
	return s.db
}

// 查看指定账户是否自毁了
func (s *StateDB) HasSelfDestructed(addr common.Address) bool {
	stateObject := s.getStateObject(addr)
	if stateObject != nil {
		return stateObject.selfDestructed
	}
	return false
}

/*
 * SETTERS
 */

// AddBalance adds amount to the account associated with addr.
// 向指定账户增加balance
func (s *StateDB) AddBalance(addr common.Address, amount *uint256.Int, reason tracing.BalanceChangeReason) uint256.Int {
	stateObject := s.getOrNewStateObject(addr)
	if stateObject == nil {
		return uint256.Int{}
	}
	return stateObject.AddBalance(amount)
}

// SubBalance subtracts amount from the account associated with addr.
// 减少指定账户的balance
func (s *StateDB) SubBalance(addr common.Address, amount *uint256.Int, reason tracing.BalanceChangeReason) uint256.Int {
	stateObject := s.getOrNewStateObject(addr)
	if stateObject == nil {
		return uint256.Int{}
	}
	if amount.IsZero() {
		return *(stateObject.Balance())
	}
	return stateObject.SetBalance(new(uint256.Int).Sub(stateObject.Balance(), amount))
}

// 设置指定账户的balance
func (s *StateDB) SetBalance(addr common.Address, amount *uint256.Int, reason tracing.BalanceChangeReason) {
	stateObject := s.getOrNewStateObject(addr)
	if stateObject != nil {
		stateObject.SetBalance(amount)
	}
}

// 设置指定账户的Nonce
func (s *StateDB) SetNonce(addr common.Address, nonce uint64) {
	stateObject := s.getOrNewStateObject(addr)
	if stateObject != nil {
		stateObject.SetNonce(nonce)
	}
}

// 设置指定账户的合约代码
func (s *StateDB) SetCode(addr common.Address, code []byte) (prev []byte) {
	stateObject := s.getOrNewStateObject(addr)
	if stateObject != nil {
		return stateObject.SetCode(crypto.Keccak256Hash(code), code)
	}
	return nil
}

// 设置指定账户的指定slot的值
func (s *StateDB) SetState(addr common.Address, key, value common.Hash) common.Hash {
	if stateObject := s.getOrNewStateObject(addr); stateObject != nil {
		return stateObject.SetState(key, value)
	}
	return common.Hash{}
}

// SetStorage replaces the entire storage for the specified account with given
// storage. This function should only be used for debugging and the mutations
// must be discarded afterwards.
// 将指定账户的整个存储树重新设置，仅作为debug使用
func (s *StateDB) SetStorage(addr common.Address, storage map[common.Hash]common.Hash) {
	// SetStorage needs to wipe the existing storage. We achieve this by marking
	// the account as self-destructed in this block. The effect is that storage
	// lookups will not hit the disk, as it is assumed that the disk data belongs
	// to a previous incarnation of the object.
	//
	// TODO (rjl493456442): This function should only be supported by 'unwritable'
	// state, and all mutations made should be discarded afterward.
	obj := s.getStateObject(addr)
	if obj != nil {
		if _, ok := s.stateObjectsDestruct[addr]; !ok {
			s.stateObjectsDestruct[addr] = obj
		}
	}
	newObj := s.createObject(addr)
	for k, v := range storage {
		newObj.SetState(k, v)
	}
	// Inherit the metadata of original object if it was existent
	if obj != nil {
		newObj.SetCode(common.BytesToHash(obj.CodeHash()), obj.code)
		newObj.SetNonce(obj.Nonce())
		newObj.SetBalance(obj.Balance())
	}
}

// SelfDestruct marks the given account as selfdestructed.
// This clears the account balance.
//
// The account's state object is still available until the state is committed,
// getStateObject will return a non-nil account after SelfDestruct.
// 将指定的账户自毁，同时返回账户中持有的ETH
// 这里思考一个问题，在stateDB对象中，还有一个叫做stateObjectsDestruct的map，
// 为什么合约自毁之后，账户不进入到这个map中？
// 这是为了账户自毁在真正commit之前可以，还可以访问这个账户，如果进入到这个map中，
// 那么通过getStateObject就取不到了，同时也避免了同一区块中同一账户可能的多次销毁，
// 所以只是在账户的stateObject上把自毁的字段改了。在处理完一个区块的所有交易之后，
// 在Finalise和Commit阶段，才会遍历相关的账户，将标记为销毁的账户放入到这个map中
func (s *StateDB) SelfDestruct(addr common.Address) uint256.Int {
	stateObject := s.getStateObject(addr)
	var prevBalance uint256.Int
	if stateObject == nil {
		return prevBalance
	}
	prevBalance = *(stateObject.Balance())
	// Regardless of whether it is already destructed or not, we do have to
	// journal the balance-change, if we set it to zero here.
	if !stateObject.Balance().IsZero() {
		stateObject.SetBalance(new(uint256.Int))
	}
	// If it is already marked as self-destructed, we do not need to add it
	// for journalling a second time.
	if !stateObject.selfDestructed {
		s.journal.destruct(addr)
		stateObject.markSelfdestructed()
	}
	return prevBalance
}

// EIP6780对于合约自毁有了新的要求，只有新合约才能自毁
func (s *StateDB) SelfDestruct6780(addr common.Address) (uint256.Int, bool) {
	stateObject := s.getStateObject(addr)
	if stateObject == nil {
		return uint256.Int{}, false
	}
	if stateObject.newContract {
		return s.SelfDestruct(addr), true
	}
	return *(stateObject.Balance()), false
}

// SetTransientState sets transient storage for a given account. It
// adds the change to the journal so that it can be rolled back
// to its previous value if there is a revert.
// 设置临时存储树中指定地址地址slot的值
func (s *StateDB) SetTransientState(addr common.Address, key, value common.Hash) {
	prev := s.GetTransientState(addr, key)
	if prev == value {
		return
	}
	s.journal.transientStateChange(addr, key, prev)
	s.setTransientState(addr, key, value)
}

// setTransientState is a lower level setter for transient storage. It
// is called during a revert to prevent modifications to the journal.
func (s *StateDB) setTransientState(addr common.Address, key, value common.Hash) {
	s.transientStorage.Set(addr, key, value)
}

// GetTransientState gets transient storage for a given account.
// 获取临时存储树中指定地址指定slot的值
func (s *StateDB) GetTransientState(addr common.Address, key common.Hash) common.Hash {
	return s.transientStorage.Get(addr, key)
}

//
// Setting, updating & deleting state object methods.
//

// updateStateObject writes the given object to the trie.
// 将账户更新到在内存中的trie中
// 其实账户自己的state_object类型也会更新自己，是更新自己的存储树和代码
// 但是这里更新的是账户的基本内容，余额，Nonce这些
func (s *StateDB) updateStateObject(obj *stateObject) {
	// Encode the account and update the account trie
	addr := obj.Address()
	if err := s.trie.UpdateAccount(addr, &obj.data, len(obj.code)); err != nil {
		s.setError(fmt.Errorf("updateStateObject (%x) error: %v", addr[:], err))
	}
	if obj.dirtyCode {
		s.trie.UpdateContractCode(obj.Address(), common.BytesToHash(obj.CodeHash()), obj.code)
	}
}

// deleteStateObject removes the given object from the state trie.
// 删除在内存中的trie中的账户
func (s *StateDB) deleteStateObject(addr common.Address) {
	if err := s.trie.DeleteAccount(addr); err != nil {
		s.setError(fmt.Errorf("deleteStateObject (%x) error: %v", addr[:], err))
	}
}

// getStateObject retrieves a state object given by the address, returning nil if
// the object is not found or was deleted in this execution context.
// 根据指定地址，从stateDB中获取对应的stateObject
func (s *StateDB) getStateObject(addr common.Address) *stateObject {
	// Prefer live objects if any is available
	// 先从map中找，如果有，直接返回
	if obj := s.stateObjects[addr]; obj != nil {
		return obj
	}
	// Short circuit if the account is already destructed in this block.
	// 再去待清理垃圾箱里找一下，如果有，返回nil
	if _, ok := s.stateObjectsDestruct[addr]; ok {
		return nil
	}
	// 更新统计值
	s.AccountLoaded++

	start := time.Now()
	// 访问数据库，获得指定地址对应的StateAccount，主外的类型
	acct, err := s.reader.Account(addr)
	if err != nil {
		s.setError(fmt.Errorf("getStateObject (%x) error: %w", addr.Bytes(), err))
		return nil
	}
	// 更新统计
	s.AccountReads += time.Since(start)

	// Short circuit if the account is not found
	if acct == nil {
		return nil
	}
	// Schedule the resolved account for prefetching if it's enabled.
	// 让预取器加载这个地址的相关trie节点
	if s.prefetcher != nil {
		if err = s.prefetcher.prefetch(common.Hash{}, s.originalRoot, common.Address{}, []common.Address{addr}, nil, true); err != nil {
			log.Error("Failed to prefetch account", "addr", addr, "err", err)
		}
	}
	// Insert into the live set
	// 根据主外的结构体，创建一个主内的结构体，再加入到stateDB中
	obj := newObject(s, addr, acct)
	s.setStateObject(obj)
	s.AccountLoaded++
	return obj
}

// 将一个stateObject存入到stateDB的map中
func (s *StateDB) setStateObject(object *stateObject) {
	s.stateObjects[object.Address()] = object
}

// getOrNewStateObject retrieves a state object or create a new state object if nil.
// 根据指定地址返回其对应的stateObject，如果返回为nil，则新建一个
func (s *StateDB) getOrNewStateObject(addr common.Address) *stateObject {
	obj := s.getStateObject(addr)
	if obj == nil {
		obj = s.createObject(addr)
	}
	return obj
}

// createObject creates a new state object. The assumption is held there is no
// existing account with the given address, otherwise it will be silently overwritten.
func (s *StateDB) createObject(addr common.Address) *stateObject {
	obj := newObject(s, addr, nil)
	s.journal.createObject(addr)
	s.setStateObject(obj)
	return obj
}

// CreateAccount explicitly creates a new state object, assuming that the
// account did not previously exist in the state. If the account already
// exists, this function will silently overwrite it which might lead to a
// consensus bug eventually.
func (s *StateDB) CreateAccount(addr common.Address) {
	s.createObject(addr)
}

// CreateContract is used whenever a contract is created. This may be preceded
// by CreateAccount, but that is not required if it already existed in the
// state due to funds sent beforehand.
// This operation sets the 'newContract'-flag, which is required in order to
// correctly handle EIP-6780 'delete-in-same-transaction' logic.
// 将一个地址标记为newContract，用于EIP6780中，关于只有新合约才可以自毁的逻辑
func (s *StateDB) CreateContract(addr common.Address) {
	obj := s.getStateObject(addr)
	if !obj.newContract {
		obj.newContract = true
		s.journal.createContract(addr)
	}
}

// Copy creates a deep, independent copy of the state.
// Snapshots of the copied state cannot be applied to the copy.
// 深拷贝一个stateDB
func (s *StateDB) Copy() *StateDB {
	// Copy all the basic fields, initialize the memory ones
	// 这里传入的参数是s.originalRoot，这是因为当前的s使用的状态树的根哈希
	// 就是s.originalRoot，确保复制的和原始的使用的相同版本的状态数据
	reader, _ := s.db.Reader(s.originalRoot) // impossible to fail
	state := &StateDB{
		db:                   s.db,
		trie:                 mustCopyTrie(s.trie),
		reader:               reader,
		originalRoot:         s.originalRoot,
		stateObjects:         make(map[common.Address]*stateObject, len(s.stateObjects)),
		stateObjectsDestruct: make(map[common.Address]*stateObject, len(s.stateObjectsDestruct)),
		mutations:            make(map[common.Address]*mutation, len(s.mutations)),
		dbErr:                s.dbErr,
		refund:               s.refund,
		thash:                s.thash,
		txIndex:              s.txIndex,
		logs:                 make(map[common.Hash][]*types.Log, len(s.logs)),
		logSize:              s.logSize,
		preimages:            maps.Clone(s.preimages),

		// Do we need to copy the access list and transient storage?
		// In practice: No. At the start of a transaction, these two lists are empty.
		// In practice, we only ever copy state _between_ transactions/blocks, never
		// in the middle of a transaction. However, it doesn't cost us much to copy
		// empty lists, so we do it anyway to not blow up if we ever decide copy them
		// in the middle of a transaction.
		accessList:       s.accessList.Copy(),
		transientStorage: s.transientStorage.Copy(),
		journal:          s.journal.copy(),
	}
	if s.witness != nil {
		state.witness = s.witness.Copy()
	}
	if s.accessEvents != nil {
		state.accessEvents = s.accessEvents.Copy()
	}
	// Deep copy cached state objects.
	for addr, obj := range s.stateObjects {
		state.stateObjects[addr] = obj.deepCopy(state)
	}
	// Deep copy destructed state objects.
	for addr, obj := range s.stateObjectsDestruct {
		state.stateObjectsDestruct[addr] = obj.deepCopy(state)
	}
	// Deep copy the object state markers.
	for addr, op := range s.mutations {
		state.mutations[addr] = op.copy()
	}
	// Deep copy the logs occurred in the scope of block
	for hash, logs := range s.logs {
		cpy := make([]*types.Log, len(logs))
		for i, l := range logs {
			cpy[i] = new(types.Log)
			*cpy[i] = *l
		}
		state.logs[hash] = cpy
	}
	return state
}

// Snapshot returns an identifier for the current revision of the state.
// 返回当前的快照id
func (s *StateDB) Snapshot() int {
	return s.journal.snapshot()
}

// RevertToSnapshot reverts all state changes made since the given revision.
// 回滚到指定的快照处
func (s *StateDB) RevertToSnapshot(revid int) {
	s.journal.revertToSnapshot(revid, s)
}

// GetRefund returns the current value of the refund counter.
// 获取refund值
func (s *StateDB) GetRefund() uint64 {
	return s.refund
}

// Finalise finalises the state by removing the destructed objects and clears
// the journal as well as the refunds. Finalise, however, will not push any updates
// into the tries just yet. Only IntermediateRoot or Commit will do that.
// 当区块中所有的交易都被执行完之后，调用此方法来管理整个区块产生的变更
// 参数是设置是否删除空账户
func (s *StateDB) Finalise(deleteEmptyObjects bool) {
	// 为预取器声明一个切片
	addressesToPrefetch := make([]common.Address, 0, len(s.journal.dirties))
	// 遍历所有被修改或者访问的地址
	for addr := range s.journal.dirties {
		obj, exist := s.stateObjects[addr]
		if !exist {
			// ripeMD is 'touched' at block 1714175, in tx 0x1237f737031e40bcde4a8b7e717b2d15e3ecadfe49bb1bbc71ee9deb09c6fcf2
			// That tx goes out of gas, and although the notion of 'touched' does not exist there, the
			// touch-event will still be recorded in the journal. Since ripeMD is a special snowflake,
			// it will persist in the journal even though the journal is reverted. In this special circumstance,
			// it may exist in `s.journal.dirties` but not in `s.stateObjects`.
			// Thus, we can safely ignore it here
			continue
		}
		// 如果账户标记为自毁，或者空账户且允许被删除的话，就标记删除此账户
		if obj.selfDestructed || (deleteEmptyObjects && obj.empty()) {
			// 删除的流程为从stateObjects中删除地址，在mutation中记录删除动作
			// 再在stateObjectsDestruct中加入被删除的地址
			delete(s.stateObjects, obj.address)
			s.markDelete(addr)
			// We need to maintain account deletions explicitly (will remain
			// set indefinitely). Note only the first occurred self-destruct
			// event is tracked.
			if _, ok := s.stateObjectsDestruct[obj.address]; !ok {
				s.stateObjectsDestruct[obj.address] = obj
			}
		} else {
			// 对于非被删除的账户，调用账户自己的finalise方法
			obj.finalise()
			// 在mutation中记录账户更新操作
			s.markUpdate(addr)
		}
		// At this point, also ship the address off to the precacher. The precacher
		// will start loading tries, and when the change is eventually committed,
		// the commit-phase will be a lot faster
		addressesToPrefetch = append(addressesToPrefetch, addr) // Copy needed for closure
	}
	// 加载预取器
	if s.prefetcher != nil && len(addressesToPrefetch) > 0 {
		if err := s.prefetcher.prefetch(common.Hash{}, s.originalRoot, common.Address{}, addressesToPrefetch, nil, false); err != nil {
			log.Error("Failed to prefetch addresses", "addresses", len(addressesToPrefetch), "err", err)
		}
	}
	// Invalidate journal because reverting across transactions is not allowed.
	// 将journal和refund都重置
	s.clearJournalAndRefund()
}

// IntermediateRoot computes the current root hash of the state trie.
// It is called in between transactions to get the root hash that
// goes into transaction receipts.
// 在交易中间的时候，计算出当前状态树的根哈希
// 我觉得这一步是真正的将一个区块中所有的变更都更新到内存中的状态树和每个账户中的存储树中去了
// 完成了这一步之后，所有的变更都被看作是一个整体了，而不会再以单个账户的变更去处理了
func (s *StateDB) IntermediateRoot(deleteEmptyObjects bool) common.Hash {
	// Finalise all the dirty storage states and write them into the tries
	// 将所有的变更都更新到状态树
	s.Finalise(deleteEmptyObjects)

	// If there was a trie prefetcher operating, terminate it async so that the
	// individual storage tries can be updated as soon as the disk load finishes.
	// 将预取器停止，并且把统计数据报告给预取器
	if s.prefetcher != nil {
		s.prefetcher.terminate(true)
		defer func() {
			s.prefetcher.report()
			s.prefetcher = nil // Pre-byzantium, unset any used up prefetcher
		}()
	}
	// Process all storage updates concurrently. The state object update root
	// method will internally call a blocking trie fetch from the prefetcher,
	// so there's no need to explicitly wait for the prefetchers to finish.
	var (
		start = time.Now()
		// Go语言的多线程技术
		workers errgroup.Group
	)
	// Verkle树暂时不支持多线程
	if s.db.TrieDB().IsVerkle() {
		// Whilst MPT storage tries are independent, Verkle has one single trie
		// for all the accounts and all the storage slots merged together. The
		// former can thus be simply parallelized, but updating the latter will
		// need concurrency support within the trie itself. That's a TODO for a
		// later time.
		workers.SetLimit(1)
	}
	// 变更所有账户的变更记录
	for addr, op := range s.mutations {
		// 如果变更已经被更新了，或者是一个删除操作，则跳过
		if op.applied || op.isDelete() {
			continue
		}
		obj := s.stateObjects[addr] // closure for the task runner below
		// Go方法是单独起一个线程去处理任务，这里每一个更新的操作只是更新自己的
		// 存储树，所以互不影响，可以多线程一起处理以提高性能
		workers.Go(func() error {
			if s.db.TrieDB().IsVerkle() {
				obj.updateTrie()
			} else {
				obj.updateRoot()

				// If witness building is enabled and the state object has a trie,
				// gather the witnesses for its specific storage trie
				if s.witness != nil && obj.trie != nil {
					s.witness.AddState(obj.trie.Witness())
				}
			}
			return nil
		})
	}
	// If witness building is enabled, gather all the read-only accesses.
	// Skip witness collection in Verkle mode, they will be gathered
	// together at the end.
	// 这是收集见证数据的
	if s.witness != nil && !s.db.TrieDB().IsVerkle() {
		// Pull in anything that has been accessed before destruction
		for _, obj := range s.stateObjectsDestruct {
			// Skip any objects that haven't touched their storage
			if len(obj.originStorage) == 0 {
				continue
			}
			if trie := obj.getPrefetchedTrie(); trie != nil {
				s.witness.AddState(trie.Witness())
			} else if obj.trie != nil {
				s.witness.AddState(obj.trie.Witness())
			}
		}
		// Pull in only-read and non-destructed trie witnesses
		for _, obj := range s.stateObjects {
			// Skip any objects that have been updated
			if _, ok := s.mutations[obj.address]; ok {
				continue
			}
			// Skip any objects that haven't touched their storage
			if len(obj.originStorage) == 0 {
				continue
			}
			if trie := obj.getPrefetchedTrie(); trie != nil {
				s.witness.AddState(trie.Witness())
			} else if obj.trie != nil {
				s.witness.AddState(obj.trie.Witness())
			}
		}
	}
	// 等待所有的线程返回结果，再继续向下执行，这和Java一样
	workers.Wait()
	// 统计耗时数据
	s.StorageUpdates += time.Since(start)

	// Now we're about to start to write changes to the trie. The trie is so far
	// _untouched_. We can check with the prefetcher, if it can give us a trie
	// which has the same root, but also has some content loaded into it.
	//
	// Don't check prefetcher if verkle trie has been used. In the context of verkle,
	// only a single trie is used for state hashing. Replacing a non-nil verkle tree
	// here could result in losing uncommitted changes from storage.
	start = time.Now()
	if s.prefetcher != nil {
		if trie := s.prefetcher.trie(common.Hash{}, s.originalRoot); trie == nil {
			log.Error("Failed to retrieve account pre-fetcher trie")
		} else {
			// 在这里，将预取器中的trie赋值给当前的trie
			s.trie = trie
		}
	}
	// Perform updates before deletions.  This prevents resolution of unnecessary trie nodes
	// in circumstances similar to the following:
	//
	// Consider nodes `A` and `B` who share the same full node parent `P` and have no other siblings.
	// During the execution of a block:
	// - `A` self-destructs,
	// - `C` is created, and also shares the parent `P`.
	// If the self-destruct is handled first, then `P` would be left with only one child, thus collapsed
	// into a shortnode. This requires `B` to be resolved from disk.
	// Whereas if the created node is handled first, then the collapse is avoided, and `B` is not resolved.
	// 先更新再压缩，可以防止可能出现的路径压缩，之后再拓展
	var (
		usedAddrs    []common.Address
		deletedAddrs []common.Address
	)
	for addr, op := range s.mutations {
		if op.applied {
			continue
		}
		op.applied = true

		if op.isDelete() {
			deletedAddrs = append(deletedAddrs, addr)
		} else {
			// 更新状态树，这是stateDB调用的针对账户的更新
			s.updateStateObject(s.stateObjects[addr])
			s.AccountUpdated += 1
		}
		usedAddrs = append(usedAddrs, addr) // Copy needed for closure
	}
	for _, deletedAddr := range deletedAddrs {
		s.deleteStateObject(deletedAddr)
		s.AccountDeleted += 1
	}
	s.AccountUpdates += time.Since(start)

	if s.prefetcher != nil {
		s.prefetcher.used(common.Hash{}, s.originalRoot, usedAddrs, nil)
	}
	// Track the amount of time wasted on hashing the account trie
	// 这个defer的意思是在当前函数执行完之后，再执行defer的代码，
	// 所以，通过这个延时机制，巧妙地计算了哈希的时间，其实也包括添加见证数据的时间
	defer func(start time.Time) { s.AccountHashes += time.Since(start) }(time.Now())

	hash := s.trie.Hash()

	// If witness building is enabled, gather the account trie witness
	if s.witness != nil {
		s.witness.AddState(s.trie.Witness())
	}
	return hash
}

// SetTxContext sets the current transaction hash and index which are
// used when the EVM emits new state logs. It should be invoked before
// transaction execution.
// 设置当前交易的交易哈希和在区块中的序号
func (s *StateDB) SetTxContext(thash common.Hash, ti int) {
	s.thash = thash
	s.txIndex = ti
}

func (s *StateDB) clearJournalAndRefund() {
	s.journal.reset()
	s.refund = 0
}

// fastDeleteStorage is the function that efficiently deletes the storage trie
// of a specific account. It leverages the associated state snapshot for fast
// storage iteration and constructs trie node deletion markers by creating
// stack trie with iterated slots.
// 使用快照来快速删除指定账户的存储树，快照树是用来快速访问状态树数据用的，会在交易都完成之后，和状态树同步
// addrHash是要被删除的账户地址的哈希值，root是被删除账户的存储树的根哈希
// 返回值中，第一个是需要删除的slot的键值对，值是nil，删除完了，第二个值是slot的原始值
// 第三个是被删除的Trie节点集合，第四个是错误信息
func (s *StateDB) fastDeleteStorage(snaps *snapshot.Tree, addrHash common.Hash, root common.Hash) (map[common.Hash][]byte, map[common.Hash][]byte, *trienode.NodeSet, error) {
	// 通过快照树得到一个遍历器
	iter, err := snaps.StorageIterator(s.originalRoot, addrHash, common.Hash{})
	if err != nil {
		return nil, nil, nil, err
	}
	// 方法结束之后释放遍历器
	defer iter.Release()

	// 把要返回的变量都准备好
	// 这里拓展一下，讲一下Node，Node用于描述状态树节点，无论是状态树，还是存储树
	// NodeSet用来管理一组节点，这里的nodes就是NodeSet类型
	var (
		nodes          = trienode.NewNodeSet(addrHash) // the set for trie node mutations (value is nil)
		storages       = make(map[common.Hash][]byte)  // the set for storage mutations (value is nil)
		storageOrigins = make(map[common.Hash][]byte)  // the set for tracking the original value of slot
	)
	// 这段代码复杂一些，一段段来看，首先是NewStackTrie方法，他返回一个StackTrie类型，赋值给stack，
	// 这是stack可以理解成一个临时的Trie，更新先都在这上面改，避免频繁的更改真实的Trie
	// 这个方法接收一个参数，这个参数是一个方法类型的参数，叫做OnTrieNode，这是一个回调函数，
	// 调用的时机是stack内部节点更新或者删除的时候，比如下面的Update方法中，有一步是
	// t.insert(t.root, k, value, nil)，在insert过程中，当出现节点更新或者删除的时候，
	// 这个回调函数就会被调用
	stack := trie.NewStackTrie(func(path []byte, hash common.Hash, blob []byte) {
		// 向NodeSet中添加一个节点，但是这是一个被删除的节点
		nodes.AddNode(path, trienode.NewDeleted())
	})
	// 开始遍历slot
	for iter.Next() {
		// 这个slot是当前slot的值
		slot := common.CopyBytes(iter.Slot())
		if err := iter.Error(); err != nil { // error might occur after Slot function
			return nil, nil, nil, err
		}
		// 获得当前slot的键
		// 这里拓展一下，就是在solidity中，当我们用到storage的时候，slot都是从0开始用的，
		// 那个slot 0, slot 1，其中的0和1叫做slot的索引值更合适，那个不是key，
		// 真正的值的key是0和1的哈希值，这一点要分清。很多时候，我们把0和1当作key是不准确的，
		// 是0和1的哈希值，其实0和1也可以当作key，通过这个key找到找到值的key
		key := iter.Hash()
		// 把这个slot的值清空
		storages[key] = nil
		// 把原始值保存
		storageOrigins[key] = slot

		// 将slot和该slot的原始值更新到stack这个临时trie中
		// 这里的本质其实是在再造一棵一摸一样的存储树，stack就是一个复制品，
		// 等到复制完毕，stack会计算一个根哈希，如果复制成功，就意味着所有的存储节点都被复制到了
		if err := stack.Update(key.Bytes(), slot); err != nil {
			return nil, nil, nil, err
		}
	}
	if err := iter.Error(); err != nil { // error might occur during iteration
		return nil, nil, nil, err
	}
	// 如果两个哈希值相同，就证明storage中所有的节点都被复制到了
	if stack.Hash() != root {
		return nil, nil, nil, fmt.Errorf("snapshot is not matched, exp %x, got %x", root, stack.Hash())
	}
	return storages, storageOrigins, nodes, nil
}

// slowDeleteStorage serves as a less-efficient alternative to "fastDeleteStorage,"
// employed when the associated state snapshot is not available. It iterates the
// storage slots along with all internal trie nodes via trie directly.
// 将指定账户的存储树删除，方法就是遍历一遍，值都变成nil
func (s *StateDB) slowDeleteStorage(addr common.Address, addrHash common.Hash, root common.Hash) (map[common.Hash][]byte, map[common.Hash][]byte, *trienode.NodeSet, error) {
	tr, err := s.db.OpenStorageTrie(s.originalRoot, addr, root, s.trie)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to open storage trie, err: %w", err)
	}
	it, err := tr.NodeIterator(nil)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to open storage iterator, err: %w", err)
	}
	var (
		nodes          = trienode.NewNodeSet(addrHash) // the set for trie node mutations (value is nil)
		storages       = make(map[common.Hash][]byte)  // the set for storage mutations (value is nil)
		storageOrigins = make(map[common.Hash][]byte)  // the set for tracking the original value of slot
	)
	for it.Next(true) {
		if it.Leaf() {
			key := common.BytesToHash(it.LeafKey())
			storages[key] = nil
			storageOrigins[key] = common.CopyBytes(it.LeafBlob())
			continue
		}
		if it.Hash() == (common.Hash{}) {
			continue
		}
		nodes.AddNode(it.Path(), trienode.NewDeleted())
	}
	if err := it.Error(); err != nil {
		return nil, nil, nil, err
	}
	return storages, storageOrigins, nodes, nil
}

// deleteStorage is designed to delete the storage trie of a designated account.
// The function will make an attempt to utilize an efficient strategy if the
// associated state snapshot is reachable; otherwise, it will resort to a less
// efficient approach.
// 删除指定账户的存储树
func (s *StateDB) deleteStorage(addr common.Address, addrHash common.Hash, root common.Hash) (map[common.Hash][]byte, map[common.Hash][]byte, *trienode.NodeSet, error) {
	var (
		err            error
		nodes          *trienode.NodeSet      // the set for trie node mutations (value is nil)
		storages       map[common.Hash][]byte // the set for storage mutations (value is nil)
		storageOrigins map[common.Hash][]byte // the set for tracking the original value of slot
	)
	// The fast approach can be failed if the snapshot is not fully
	// generated, or it's internally corrupted. Fallback to the slow
	// one just in case.
	snaps := s.db.Snapshot()
	if snaps != nil {
		storages, storageOrigins, nodes, err = s.fastDeleteStorage(snaps, addrHash, root)
	}
	if snaps == nil || err != nil {
		storages, storageOrigins, nodes, err = s.slowDeleteStorage(addr, addrHash, root)
	}
	if err != nil {
		return nil, nil, nil, err
	}
	return storages, storageOrigins, nodes, nil
}

// handleDestruction processes all destruction markers and deletes the account
// and associated storage slots if necessary. There are four potential scenarios
// as following:
//
//	(a) the account was not existent and be marked as destructed
//	(b) the account was not existent and be marked as destructed,
//	    however, it's resurrected later in the same block.
//	(c) the account was existent and be marked as destructed
//	(d) the account was existent and be marked as destructed,
//	    however it's resurrected later in the same block.
//
// In case (a), nothing needs be deleted, nil to nil transition can be ignored.
// In case (b), nothing needs be deleted, nil is used as the original value for
// newly created account and storages
// In case (c), **original** account along with its storages should be deleted,
// with their values be tracked as original value.
// In case (d), **original** account along with its storages should be deleted,
// with their values be tracked as original value.
// 处理自毁账户，noStorageWiping是说明是否清空被删除账户的storage
func (s *StateDB) handleDestruction(noStorageWiping bool) (map[common.Hash]*accountDelete, []*trienode.NodeSet, error) {
	var (
		nodes []*trienode.NodeSet
		buf   = crypto.NewKeccakState()
		// 这个accountDelete和之前接触过的accountUpdate是一个道理，用来存储一些账户的变更，然后通过名字来区分用途，
		// 这个就是为了账户删除而存储的
		deletes = make(map[common.Hash]*accountDelete)
	)
	for addr, prevObj := range s.stateObjectsDestruct {
		prev := prevObj.origin

		// The account was non-existent, and it's marked as destructed in the scope
		// of block. It can be either case (a) or (b) and will be interpreted as
		// null->null state transition.
		// - for (a), skip it without doing anything
		// - for (b), the resurrected account with nil as original will be handled afterwards
		if prev == nil {
			continue
		}
		// The account was existent, it can be either case (c) or (d).
		addrHash := crypto.HashData(buf, addr.Bytes())
		op := &accountDelete{
			address: addr,
			origin:  types.SlimAccountRLP(*prev),
		}
		deletes[addrHash] = op

		// Short circuit if the origin storage was empty.
		if prev.Root == types.EmptyRootHash || s.db.TrieDB().IsVerkle() {
			continue
		}
		if noStorageWiping {
			return nil, nil, fmt.Errorf("unexpected storage wiping, %x", addr)
		}
		// 清空被删除账户的storage
		// Remove storage slots belonging to the account.
		storages, storagesOrigin, set, err := s.deleteStorage(addr, addrHash, prev.Root)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to delete storage, err: %w", err)
		}
		op.storages = storages
		op.storagesOrigin = storagesOrigin

		// Aggregate the associated trie node changes.
		nodes = append(nodes, set)
	}
	return deletes, nodes, nil
}

// GetTrie returns the account trie.
func (s *StateDB) GetTrie() Trie {
	return s.trie
}

// commit gathers the state mutations accumulated along with the associated
// trie changes, resetting all internal flags with the new state as the base.
// 这一步依然还没有向硬盘存储，还没动真格的
func (s *StateDB) commit(deleteEmptyObjects bool, noStorageWiping bool) (*stateUpdate, error) {
	// Short circuit in case any database failure occurred earlier.
	// 如果执行过程中出现错误，则终止提交
	if s.dbErr != nil {
		return nil, fmt.Errorf("commit aborted due to earlier error: %v", s.dbErr)
	}
	// Finalize any pending changes and merge everything into the tries
	// 将需要更新的状态都更新到内存中的Trie中去
	s.IntermediateRoot(deleteEmptyObjects)

	// Short circuit if any error occurs within the IntermediateRoot.
	if s.dbErr != nil {
		return nil, fmt.Errorf("commit aborted due to database error: %v", s.dbErr)
	}
	// Commit objects to the trie, measuring the elapsed time
	var (
		// 一些用于统计耗时的变量
		accountTrieNodesUpdated int
		accountTrieNodesDeleted int
		storageTrieNodesUpdated int
		storageTrieNodesDeleted int

		// Go语言的互斥锁，和Java的Synchronized差不多
		lock sync.Mutex // protect two maps below
		// 这个nodes存储了状态树和存储树中所有的变更的节点
		// 这个结构可以存储多个NodeSet，每个NodeSet都可以表示某个状态树或者存储树的变更
		// 这个nodes会把所有的节点的变更都存储起来
		nodes = trienode.NewMergedNodeSet() // aggregated trie nodes
		// 声明一个保存账户更新的map，键是账户地址哈希，值是对应的账户的更新结构
		updates = make(map[common.Hash]*accountUpdate, len(s.mutations)) // aggregated account updates

		// merge aggregates the dirty trie nodes into the global set.
		//
		// Given that some accounts may be destroyed and then recreated within
		// the same block, it's possible that a node set with the same owner
		// may already exists. In such cases, these two sets are combined, with
		// the later one overwriting the previous one if any nodes are modified
		// or deleted in both sets.
		//
		// merge run concurrently across  all the state objects and account trie.
		merge = func(set *trienode.NodeSet) error {
			if set == nil {
				return nil
			}
			lock.Lock()
			defer lock.Unlock()

			updates, deletes := set.Size()
			if set.Owner == (common.Hash{}) {
				// owner是空哈希，就代表是状态树的节点
				accountTrieNodesUpdated += updates
				accountTrieNodesDeleted += deletes
			} else {
				// 存储树的节点
				storageTrieNodesUpdated += updates
				storageTrieNodesDeleted += deletes
			}
			// 将变更的节点都合并到nodes中
			return nodes.Merge(set)
		}
	)
	// Given that some accounts could be destroyed and then recreated within
	// the same block, account deletions must be processed first. This ensures
	// that the storage trie nodes deleted during destruction and recreated
	// during subsequent resurrection can be combined correctly.
	// 处理自毁账户
	deletes, delNodes, err := s.handleDestruction(noStorageWiping)
	if err != nil {
		return nil, err
	}
	// 将自毁账户中被清空的节点也合并到nodes中
	for _, set := range delNodes {
		if err := merge(set); err != nil {
			return nil, err
		}
	}
	// Handle all state updates afterwards, concurrently to one another to shave
	// off some milliseconds from the commit operation. Also accumulate the code
	// writes to run in parallel with the computations.
	var (
		start   = time.Now()
		root    common.Hash
		workers errgroup.Group
	)
	// Schedule the account trie first since that will be the biggest, so give
	// it the most time to crunch.
	//
	// TODO(karalabe): This account trie commit is *very* heavy. 5-6ms at chain
	// heads, which seems excessive given that it doesn't do hashing, it just
	// shuffles some data. For comparison, the *hashing* at chain head is 2-3ms.
	// We need to investigate what's happening as it seems something's wonky.
	// Obviously it's not an end of the world issue, just something the original
	// code didn't anticipate for.
	// 起一个线程去更新状态树，更新状态数比较耗时，可以先搞着
	workers.Go(func() error {
		// Write the account trie changes, measuring the amount of wasted time
		// 更新状态树，得到新的根哈希和修改过的节点集合
		newroot, set := s.trie.Commit(true)
		root = newroot

		// 将脏的节点集合合并到nodes中
		if err := merge(set); err != nil {
			return err
		}
		s.AccountCommits = time.Since(start)
		return nil
	})
	// Schedule each of the storage tries that need to be updated, so they can
	// run concurrently to one another.
	//
	// TODO(karalabe): Experimentally, the account commit takes approximately the
	// same time as all the storage commits combined, so we could maybe only have
	// 2 threads in total. But that kind of depends on the account commit being
	// more expensive than it should be, so let's fix that and revisit this todo.
	for addr, op := range s.mutations {
		if op.isDelete() {
			continue
		}
		// Write any contract code associated with the state object
		obj := s.stateObjects[addr]
		if obj == nil {
			return nil, errors.New("missing state object")
		}
		// Run the storage updates concurrently to one another
		workers.Go(func() error {
			// Write any storage changes in the state object to its storage trie
			// 每个脏账户单独起一个线程去更新自己的存储树，返回脏节点，也更新到nodes中去
			update, set, err := obj.commit()
			if err != nil {
				return err
			}
			if err := merge(set); err != nil {
				return err
			}
			lock.Lock()
			updates[obj.addrHash] = update
			s.StorageCommits = time.Since(start) // overwrite with the longest storage commit runtime
			lock.Unlock()
			return nil
		})
	}
	// Wait for everything to finish and update the metrics
	// 等待所有的线程都完成
	if err := workers.Wait(); err != nil {
		return nil, err
	}

	// 统计工作
	accountReadMeters.Mark(int64(s.AccountLoaded))
	storageReadMeters.Mark(int64(s.StorageLoaded))
	accountUpdatedMeter.Mark(int64(s.AccountUpdated))
	storageUpdatedMeter.Mark(s.StorageUpdated.Load())
	accountDeletedMeter.Mark(int64(s.AccountDeleted))
	storageDeletedMeter.Mark(s.StorageDeleted.Load())
	accountTrieUpdatedMeter.Mark(int64(accountTrieNodesUpdated))
	accountTrieDeletedMeter.Mark(int64(accountTrieNodesDeleted))
	storageTriesUpdatedMeter.Mark(int64(storageTrieNodesUpdated))
	storageTriesDeletedMeter.Mark(int64(storageTrieNodesDeleted))

	// Clear the metric markers
	s.AccountLoaded, s.AccountUpdated, s.AccountDeleted = 0, 0, 0
	s.StorageLoaded = 0
	s.StorageUpdated.Store(0)
	s.StorageDeleted.Store(0)

	// Clear all internal flags and update state root at the end.
	// 一些整理工作，将一些变量清空，以及用新的值代替旧的值作为初始值
	s.mutations = make(map[common.Address]*mutation)
	s.stateObjectsDestruct = make(map[common.Address]*stateObject)

	origin := s.originalRoot
	s.originalRoot = root

	// 生成一个stateUpdate对象，返回
	return newStateUpdate(noStorageWiping, origin, root, deletes, updates, nodes), nil
}

// commitAndFlush is a wrapper of commit which also commits the state mutations
// to the configured data stores.
func (s *StateDB) commitAndFlush(block uint64, deleteEmptyObjects bool, noStorageWiping bool) (*stateUpdate, error) {
	// commit之后，将各项更新之后，返回一个stateUpdate实例，里面包含了变更信息
	ret, err := s.commit(deleteEmptyObjects, noStorageWiping)
	if err != nil {
		return nil, err
	}
	// Commit dirty contract code if any exists
	// 在这里把代码更新写入数据库
	if db := s.db.TrieDB().Disk(); db != nil && len(ret.codes) > 0 {
		batch := db.NewBatch()
		for _, code := range ret.codes {
			rawdb.WriteCode(batch, code.hash, code.blob)
		}
		if err := batch.Write(); err != nil {
			return nil, err
		}
	}
	if !ret.empty() {
		// If snapshotting is enabled, update the snapshot tree with this new version
		if snap := s.db.Snapshot(); snap != nil && snap.Snapshot(ret.originRoot) != nil {
			start := time.Now()
			// 更新快照树，快照树用于快速遍历，之前删除账户的时候用过
			if err := snap.Update(ret.root, ret.originRoot, ret.accounts, ret.storages); err != nil {
				log.Warn("Failed to update snapshot tree", "from", ret.originRoot, "to", ret.root, "err", err)
			}
			// Keep 128 diff layers in the memory, persistent layer is 129th.
			// - head layer is paired with HEAD state
			// - head-1 layer is paired with HEAD-1 state
			// - head-127 layer(bottom-most diff layer) is paired with HEAD-127 state
			// 快照树最多128层
			if err := snap.Cap(ret.root, TriesInMemory); err != nil {
				log.Warn("Failed to cap snapshot tree", "root", ret.root, "layers", TriesInMemory, "err", err)
			}
			s.SnapshotCommits += time.Since(start)
		}
		// If trie database is enabled, commit the state update as a new layer
		// 将所有脏节点更新到数据库中
		if db := s.db.TrieDB(); db != nil {
			start := time.Now()
			if err := db.Update(ret.root, ret.originRoot, block, ret.nodes, ret.stateSet()); err != nil {
				return nil, err
			}
			s.TrieDBCommits += time.Since(start)
		}
	}
	// 更新reader
	s.reader, _ = s.db.Reader(s.originalRoot)
	return ret, err
}

// Commit writes the state mutations into the configured data stores.
//
// Once the state is committed, tries cached in stateDB (including account
// trie, storage tries) will no longer be functional. A new state instance
// must be created with new root and updated database for accessing post-
// commit states.
//
// The associated block number of the state transition is also provided
// for more chain context.
//
// noStorageWiping is a flag indicating whether storage wiping is permitted.
// Since self-destruction was deprecated with the Cancun fork and there are
// no empty accounts left that could be deleted by EIP-158, storage wiping
// should not occur.
func (s *StateDB) Commit(block uint64, deleteEmptyObjects bool, noStorageWiping bool) (common.Hash, error) {
	ret, err := s.commitAndFlush(block, deleteEmptyObjects, noStorageWiping)
	if err != nil {
		return common.Hash{}, err
	}
	return ret.root, nil
}

// Prepare handles the preparatory steps for executing a state transition with.
// This method must be invoked before state transition.
//
// Berlin fork:
// - Add sender to access list (2929)
// - Add destination to access list (2929)
// - Add precompiles to access list (2929)
// - Add the contents of the optional tx access list (2930)
//
// Potential EIPs:
// - Reset access list (Berlin)
// - Add coinbase to access list (EIP-3651)
// - Reset transient storage (EIP-1153)
// 为stateDB预载入一些资源，便于高效处理
func (s *StateDB) Prepare(rules params.Rules, sender, coinbase common.Address, dst *common.Address, precompiles []common.Address, list types.AccessList) {
	if rules.IsEIP2929 && rules.IsEIP4762 {
		panic("eip2929 and eip4762 are both activated")
	}
	if rules.IsEIP2929 {
		// Clear out any leftover from previous executions
		al := newAccessList()
		s.accessList = al

		al.AddAddress(sender)
		if dst != nil {
			al.AddAddress(*dst)
			// If it's a create-tx, the destination will be added inside evm.create
		}
		for _, addr := range precompiles {
			al.AddAddress(addr)
		}
		for _, el := range list {
			al.AddAddress(el.Address)
			for _, key := range el.StorageKeys {
				al.AddSlot(el.Address, key)
			}
		}
		if rules.IsShanghai { // EIP-3651: warm coinbase
			al.AddAddress(coinbase)
		}
	}
	// Reset transient storage at the beginning of transaction execution
	s.transientStorage = newTransientStorage()
}

// AddAddressToAccessList adds the given address to the access list
func (s *StateDB) AddAddressToAccessList(addr common.Address) {
	if s.accessList.AddAddress(addr) {
		s.journal.accessListAddAccount(addr)
	}
}

// AddSlotToAccessList adds the given (address, slot)-tuple to the access list
func (s *StateDB) AddSlotToAccessList(addr common.Address, slot common.Hash) {
	addrMod, slotMod := s.accessList.AddSlot(addr, slot)
	if addrMod {
		// In practice, this should not happen, since there is no way to enter the
		// scope of 'address' without having the 'address' become already added
		// to the access list (via call-variant, create, etc).
		// Better safe than sorry, though
		s.journal.accessListAddAccount(addr)
	}
	if slotMod {
		s.journal.accessListAddSlot(addr, slot)
	}
}

// AddressInAccessList returns true if the given address is in the access list.
func (s *StateDB) AddressInAccessList(addr common.Address) bool {
	return s.accessList.ContainsAddress(addr)
}

// SlotInAccessList returns true if the given (address, slot)-tuple is in the access list.
func (s *StateDB) SlotInAccessList(addr common.Address, slot common.Hash) (addressPresent bool, slotPresent bool) {
	return s.accessList.Contains(addr, slot)
}

// markDelete is invoked when an account is deleted but the deletion is
// not yet committed. The pending mutation is cached and will be applied
// all together
// 在mutation里面记录一下账户被删除
func (s *StateDB) markDelete(addr common.Address) {
	if _, ok := s.mutations[addr]; !ok {
		s.mutations[addr] = &mutation{}
	}
	s.mutations[addr].applied = false
	s.mutations[addr].typ = deletion
}

// 在mutation里面记录账户被更新
func (s *StateDB) markUpdate(addr common.Address) {
	if _, ok := s.mutations[addr]; !ok {
		s.mutations[addr] = &mutation{}
	}
	s.mutations[addr].applied = false
	s.mutations[addr].typ = update
}

// PointCache returns the point cache used by verkle tree.
func (s *StateDB) PointCache() *utils.PointCache {
	return s.db.PointCache()
}

// Witness retrieves the current state witness being collected.
func (s *StateDB) Witness() *stateless.Witness {
	return s.witness
}

func (s *StateDB) AccessEvents() *AccessEvents {
	return s.accessEvents
}
