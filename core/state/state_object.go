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

package state

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/log"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-ethereum/trie/trienode"
	"github.com/holiman/uint256"
)

type Storage map[common.Hash]common.Hash

func (s Storage) Copy() Storage {
	return maps.Clone(s)
}

// stateObject represents an Ethereum account which is being modified.
//
// The usage pattern is as follows:
// - First you need to obtain a state object.
// - Account values as well as storages can be accessed and modified through the object.
// - Finally, call commit to return the changes of storage trie and update account data.
// stateObject表示一个完整的账户对象，但是我们在types文件夹下，还有一个StateAccount，也是账户对象，那它们的区别是什么？
// 简单说，就是一个主内，一个主外。这里的stateObject包含的数据比较更多一些。为什么说主内呢？
// 因为他主要负责对区块链进行状态更新，存储更新，代码更新，自毁等操作，是对区块链内部进行修改。
// 这也是为什么他叫做stateObject，他是一个状态体，处于可变状态下，所以，这里要处理，也就是如何让这个可变体进行变化，
// 这种变化，主要就是对Trie树进行改变，进而改变数据库，使得修改可以持久化的保存在硬盘。
// 这一系列的过程，可以看作是区块链内部做的一系列更新，所以叫做主内。
// 而当改变结束，状态确定之后，那么可以用types文件夹下的StateAccount来表示一个账户的静态信息，此时就是主外，
// 就是当这个账户信息需要与外界进行沟通了，主要是网络传输之类的，那么就用这个StateAccount实例
type stateObject struct {
	// 状态数据库，在处理区块的时候，就是使用这个数据库来保存变更，向状态树和数据库提交变更，属于数据库的接口
	db *StateDB
	// 账户地址
	address common.Address // address of ethereum account
	// 账户地址的哈希值，计算方式为crypto.Keccak256Hash(address[:])，先将地址转为字节切片，在取哈希
	addrHash common.Hash // hash of ethereum address of the account
	// 账户在未改变时候的静态状态
	origin *types.StateAccount // Account original data without any change applied, nil means it was not existent
	// 账户变更之后的状态
	data types.StateAccount // Account data with all mutations applied in the scope of block

	// Write caches.
	// 账户的存储树，接口类型
	trie Trie // storage trie, which becomes non-nil on first access
	// 合约字节码
	code []byte // contract bytecode, which gets set when code is loaded

	// 以下四个storage是为了在交易和区块两个层面都管理好slot在各阶段的值，
	// 在提交之前把原值和修改值都记录下来，只要不提交，如果需要回滚的话，就可以根据这些记录来回滚
	// 当前区块访问过的storage，只要被访问过，就记录到这里，因为一访问就记录，所以记录的都是原始值
	originStorage Storage // Storage entries that have been accessed within the current block
	// 当前交易修改的storage，当交易完成之后，这些storage会合并到pendingStorage中，然后此storage会被清空
	dirtyStorage Storage // Storage entries that have been modified within the current transaction
	// 当前区块修改的storage
	pendingStorage Storage // Storage entries that have been modified within the current block

	// uncommittedStorage tracks a set of storage entries that have been modified
	// but not yet committed since the "last commit operation", along with their
	// original values before mutation.
	//
	// Specifically, the commit will be performed after each transaction before
	// the byzantium fork, therefore the map is already reset at the transaction
	// boundary; however post the byzantium fork, the commit will only be performed
	// at the end of block, this set essentially tracks all the modifications
	// made within the block.
	// 拜占庭升级之后，这个值记录区块内没有commit，但是被脏了的storage的原始值，注意是原始值
	uncommittedStorage Storage

	// Cache flags.
	// 代码是否已经被修改的表示，我发现在geth中，一旦和共识内容相关的数据被修改了之后，就管这个数据叫dirty了
	dirtyCode bool // true if the code was updated

	// Flag whether the account was marked as self-destructed. The self-destructed
	// account is still accessible in the scope of same transaction.
	// 账户是否在交易过程中被销毁，在同一笔交易中，销毁的合约依然可以被访问
	selfDestructed bool

	// This is an EIP-6780 flag indicating whether the object is eligible for
	// self-destruct according to EIP-6780. The flag could be set either when
	// the contract is just created within the current transaction, or when the
	// object was previously existent and is being deployed as a contract within
	// the current transaction.
	// 账户是否是当前交易中刚部署的新合约，这个变量是和自毁操作相配合的，只有新合约在部署的时候
	// 才能执行自毁操作，旧合约，或者部署这个新合约的交易结束之后的合约，就都不能自毁了
	newContract bool
}

// empty returns whether the account is considered empty.
// 判断账户是否为空，这里使用的是访问最新状态的data，而非原始状态origin，所以很可能这个方法
// 会在交易结束之后被调用，来观察是否为空账户，这样空账户就有可能被删除，以节省状态树的空间
func (s *stateObject) empty() bool {
	return s.data.Nonce == 0 && s.data.Balance.IsZero() && bytes.Equal(s.data.CodeHash, types.EmptyCodeHash.Bytes())
}

// newObject creates a state object.
// 创建一个新的账户对象
func newObject(db *StateDB, address common.Address, acct *types.StateAccount) *stateObject {
	// 在这里是一个指针赋值，也就是说，origin和acct共同指向一块内存，共享同一块数据
	origin := acct
	if acct == nil {
		acct = types.NewEmptyStateAccount()
	}
	return &stateObject{
		db:       db,
		address:  address,
		addrHash: crypto.Keccak256Hash(address[:]),
		origin:   origin,
		// 在这里思考一个问题，就是在这里data对*acct进行了浅拷贝，但是里面还有一个指针类型的Balance *uint256.Int，
		// 和字节切片CodeHash []byte，这两个是引用类型，那么当data要修改这两个变量的时候，不是也会把原始数据也修改了吗？
		// 其实geth采用了一种叫做延迟深拷贝的方法，在需要进行修改的之前，在进行深拷贝，这样做可以避免不必要的内存，
		// 因为不确定哪些变量是需要修改的，所以为了不增加额外的开销，采用这种延迟深拷贝的方式来避免修改原始数据
		// 其实stateObject的处理方式应该叫做保护性复制，是通过journal记录下原始值，然后再做修改，其实随着data被修改，
		// origin中和data使用同一块内存的值也被修改了。
		// TODO 这里ChatGPT回答的并不是很好，我需要再研究一下，但是起码有journal记录下来了原始值，但是从现在的代码来看，
		// 修改的值确实也把origin给修改了
		data:               *acct,
		originStorage:      make(Storage),
		dirtyStorage:       make(Storage),
		pendingStorage:     make(Storage),
		uncommittedStorage: make(Storage),
	}
}

// 将账户标记为自毁
func (s *stateObject) markSelfdestructed() {
	s.selfDestructed = true
}

// 将账户标记为已访问。一个账户是否被访问和是否可能被删除息息相关，
// 如果一个账户被访问过，那么即使是空账户，也不能被删除
// 这里拓展一下，对于touch是否算作是dirty，state_object和journal
// 的理解是不同的，对于journal来说，涉及到访问过与否与空账户被删除的问题，
// 所以对行为的追踪更严格，所以touch，也就是仅仅是访问，也算是dirty，
// 而对于state_object来说，只有被修改了的，才算是dirty
func (s *stateObject) touch() {
	s.db.journal.touchChange(s.address)
}

// getTrie returns the associated storage trie. The trie will be opened if it's
// not loaded previously. An error will be returned if trie can't be loaded.
//
// If a new trie is opened, it will be cached within the state object to allow
// subsequent reads to expand the same trie instead of reloading from disk.
// 得到账户的存储树，storage trie，如果是nil的话，是从硬盘取到的Trie，是最新的
func (s *stateObject) getTrie() (Trie, error) {
	if s.trie == nil {
		tr, err := s.db.db.OpenStorageTrie(s.db.originalRoot, s.address, s.data.Root, s.db.trie)
		if err != nil {
			return nil, err
		}
		s.trie = tr
	}
	return s.trie, nil
}

// getPrefetchedTrie returns the associated trie, as populated by the prefetcher
// if it's available.
//
// Note, opposed to getTrie, this method will *NOT* blindly cache the resulting
// trie in the state object. The caller might want to do that, but it's cleaner
// to break the hidden interdependency between retrieving tries from the db or
// from the prefetcher.
// 从提前加载的预取器中加载Trie
// prefetcher是在刚开始处理区块的时候，将这些Trie加载到内存中，和数据库中的Trie是数据隔离的，
// 所以使用他可能造成的问题是有可能得不到最新的Trie数据，prefetcher只能代表区块一开始的时候
// 的数据，但由于他是在内存中，所以相较于从硬盘中去取最新的Trie，速度上要快，但数据可能滞后
// 这里做一下更新，就是这个预取的工作其实在交易进行中的时候也会去做的，比如调用GetCommittedState
// 的时候，这种在交易中的调用是为了同一区块中之后的交易可以在访问相同地址的相同slot的时候，可以
// 从内存中直接读取，以提高性能。而且，数据一致性是有保证的，当prefetcher向内存中加载数据的时候，
// 是异步加载，不阻塞主线程，但是在加载未完成的时候，是不会把数据向外提供的，所以prefetcher不会
// 提供过期数据，数据的正确性是有保证的
func (s *stateObject) getPrefetchedTrie() Trie {
	// If there's nothing to meaningfully return, let the user figure it out by
	// pulling the trie from disk.
	if (s.data.Root == types.EmptyRootHash && !s.db.db.TrieDB().IsVerkle()) || s.db.prefetcher == nil {
		return nil
	}
	// Attempt to retrieve the trie from the prefetcher
	return s.db.prefetcher.trie(s.addrHash, s.data.Root)
}

// GetState retrieves a value associated with the given storage key.
// 从账户的storage中通过key读取相应的value，读取过程是分几个层次的，优先读取最新数据
func (s *stateObject) GetState(key common.Hash) common.Hash {
	value, _ := s.getState(key)
	return value
}

// getState retrieves a value associated with the given storage key, along with
// its original value.
func (s *stateObject) getState(key common.Hash) (common.Hash, common.Hash) {
	// 获取已经提交的值
	origin := s.GetCommittedState(key)
	// 获取未提交变更的值，只要dirtyStorage里面有值，那一定是还未commit的，就是最新的
	// 在Go语言中，访问map会返回两个变量，第一个是值，第二个是bool，表示key是否存在
	value, dirty := s.dirtyStorage[key]
	if dirty {
		// 如果有未提交的值，优先返回未提交的值，也就是最新的值
		return value, origin
	}
	// 返回原始值
	return origin, origin
}

// GetCommittedState retrieves the value associated with the specific key
// without any mutations caused in the current execution.
func (s *stateObject) GetCommittedState(key common.Hash) common.Hash {
	// If we have a pending write or clean cached, return that
	// 先看一下是否在区块级别未提交的变更中，如果有，直接返回
	if value, pending := s.pendingStorage[key]; pending {
		return value
	}
	// 如果在已访问的变更中，如果有，直接返回
	if value, cached := s.originStorage[key]; cached {
		return value
	}

	// If the object was destructed in *this* block (and potentially resurrected),
	// the storage has been cleared out, and we should *not* consult the previous
	// database about any storage values. The only possible alternatives are:
	//   1) resurrect happened, and new slot values were set -- those should
	//      have been handles via pendingStorage above.
	//   2) we don't have new values, and can deliver empty response back
	// 如果当前的账户已经被放入临时垃圾箱，等待被清理的话，那么此时，就应该直接返回空值，
	// 虽然此时由于还未commit，在状态树中，还是可以查到值的，但是基于逻辑，既然是要被删除
	// 的账号，就不应该再返回值了，所以返回空值
	if _, destructed := s.db.stateObjectsDestruct[s.address]; destructed {
		s.originStorage[key] = common.Hash{} // track the empty slot as origin value
		return common.Hash{}
	}

	// 以上都是为了性能，先从内存里面找，找不到的话，接下来就到数据库中去找
	// 更新计数器，用于stateDB的统计
	s.db.StorageLoaded++

	// 计时，用于性能统计
	start := time.Now()
	// 这一步就是读取数据库取值
	// 这里拓展一下Go语言的接口嵌套，也就是接口里面还有接口，此时父接口是自动拥有子接口里面的
	// 所有方法的，所以在这里，Reader接口可以直接调用他的子接口StateReader中的Storage方法
	value, err := s.db.reader.Storage(s.address, key)
	if err != nil {
		s.db.setError(err)
		return common.Hash{}
	}
	// 将访问数据库花的时间更新到StateDB实例上，用于性能统计
	s.db.StorageReads += time.Since(start)

	// Schedule the resolved storage slots for prefetching if it's enabled.
	// 如果stateDB启用了预取器，那么就把刚才取到的值存入预取器中，这样下次再访问这个key的时候，会从
	// 内存中取对应的值，更快速
	// 这里注意一下，就是这个预取的行为是为了区块中之后的交易可以快速取同样地址，同样key的时候才存的，
	// 而不是为了当前的交易，当前的交易中的storage已经由originStorage等几个storage管理起来了
	if s.db.prefetcher != nil && s.data.Root != types.EmptyRootHash {
		if err = s.db.prefetcher.prefetch(s.addrHash, s.origin.Root, s.address, nil, []common.Hash{key}, true); err != nil {
			log.Error("Failed to prefetch storage slot", "addr", s.address, "key", key, "err", err)
		}
	}
	// 将刚取到的key，value存入到访问过的storage中
	s.originStorage[key] = value
	return value
}

// SetState updates a value in account storage.
// It returns the previous value
// 将storage中的值更新，这里可以发现，这里的更新，只是更新了journal，和dirtyStorage，
// 此时还并没有真正的对底层的数据库进行更新，只是把更新存在了journal和缓存中
func (s *stateObject) SetState(key, value common.Hash) common.Hash {
	// If the new value is the same as old, don't set. Otherwise, track only the
	// dirty changes, supporting reverting all of it back to no change.
	// 先看一下现在的值，如果要更新的值和现在的值一样，就不更新，直接返回
	prev, origin := s.getState(key)
	if prev == value {
		return prev
	}
	// New value is different, update and journal the change
	// 将journal更新一下
	s.db.journal.storageChange(s.address, key, prev, origin)
	s.setState(key, value, origin)
	return prev
}

// setState updates a value in account dirty storage. The dirtiness will be
// removed if the value being set equals to the original value.
func (s *stateObject) setState(key common.Hash, value common.Hash, origin common.Hash) {
	// Storage slot is set back to its original value, undo the dirty marker
	// 如果更新的值和区块原始值相同的话，那么直接把dirtyStorage中这个key给删掉，
	// 就当作什么都每发生过，可能原始值是1，更新成2，又更新成1，那么此时，从修改的角度来说，
	// 不管中间发生了什么，从原始值和最新值来说，是没有变化的，所以可以当作从没修改过
	// 这里更新一下，这里未必一定是区块原始值，也有可能是被同一区块中前面的交易给修改了，
	// 这个origin也可能是来自于pendingStorage，但是因为dirtyStorage之后也会添加到
	// pendingStorage上去，当值一样的话，也没必要添加，所以这里可以删除
	if value == origin {
		delete(s.dirtyStorage, key)
		return
	}
	// 将更新后的值保存在脏storage中，交易结束之后，脏storage中的键值对会添加到区块修改的
	// 那个storage中，然后脏storage被清空，等待下一个交易
	// 所以，所谓的更新，其实只是更新了journal和dirtyStorage，还没有更新到数据库
	s.dirtyStorage[key] = value
}

// finalise moves all dirty storage slots into the pending area to be hashed or
// committed later. It is invoked at the end of every transaction.
// 在每个交易完成之后，这个方法会被调用，以管理变更，以及加载预取器等
func (s *stateObject) finalise() {
	// 先声明一个切片，用来保存一些被修改的slot，这些slot会被预取器加载，以加速后面交易的读取速度
	slotsToPrefetch := make([]common.Hash, 0, len(s.dirtyStorage))
	// 开始对脏storage中的每个键值对进行处理
	for key, value := range s.dirtyStorage {
		if origin, exist := s.uncommittedStorage[key]; exist && origin == value {
			// The slot is reverted to its original value, delete the entry
			// to avoid thrashing the data structures.
			// 如果修改来，修改去，又改成原始值，那么就当作无事发生，和setState的处理思路一样
			// 注意，uncommittedStorage记录的是原始值
			delete(s.uncommittedStorage, key)
		} else if exist {
			// The slot is modified to another value and the slot has been
			// tracked for commit, do nothing here.
			// 既然是存在，那么这个key一定被修改过，所以被记录到了uncommittedStorage中
			// 此时，uncommittedStorage中这个key的origin值已经被记录过了，所以不用做什么
		} else {
			// The slot is different from its original value and hasn't been
			// tracked for commit yet.
			// 第一次修改，先把原始值记录到uncommittedStorage中，
			// 一定不是来自于pendingStorage，因为只有修改过的才pending，一修改的话，
			// 一定会在uncommittedStorage保存原始值，这里的exist就一定是true
			s.uncommittedStorage[key] = s.GetCommittedState(key)
			// 将slot的key更新到slotsToPrefetch上去，之后根据这个去预取
			slotsToPrefetch = append(slotsToPrefetch, key) // Copy needed for closure
		}
		// Aggregate the dirty storage slots into the pending area. It might
		// be possible that the value of tracked slot here is same with the
		// one in originStorage (e.g. the slot was modified in tx_a and then
		// modified back in tx_b). We can't blindly remove it from pending
		// map as the dirty slot might have been committed already (before the
		// byzantium fork) and entry is necessary to modify the value back.
		// 将脏storage中的键值对赋值到pendingStorage中
		s.pendingStorage[key] = value
	}
	// 启动预取器，将slotsToPrefetch中的slot都异步预取到内存中，加速后面交易的读取速度
	if s.db.prefetcher != nil && len(slotsToPrefetch) > 0 && s.data.Root != types.EmptyRootHash {
		if err := s.db.prefetcher.prefetch(s.addrHash, s.data.Root, s.address, nil, slotsToPrefetch, false); err != nil {
			log.Error("Failed to prefetch slots", "addr", s.address, "slots", len(slotsToPrefetch), "err", err)
		}
	}
	// 清空脏storage
	if len(s.dirtyStorage) > 0 {
		s.dirtyStorage = make(Storage)
	}
	// Revoke the flag at the end of the transaction. It finalizes the status
	// of the newly-created object as it's no longer eligible for self-destruct
	// by EIP-6780. For non-newly-created objects, it's a no-op.
	// 将新合约标签置为false，防止之后合约再自毁，标记为false之后，合约无法自毁
	s.newContract = false
}

// updateTrie is responsible for persisting cached storage changes into the
// object's storage trie. In case the storage trie is not yet loaded, this
// function will load the trie automatically. If any issues arise during the
// loading or updating of the trie, an error will be returned. Furthermore,
// this function will return the mutated storage trie, or nil if there is no
// storage change at all.
//
// It assumes all the dirty storage slots have been finalized before.
// 在一笔交易被执行之后，并且调用了finalize方法之后，这个方法会将这笔交易做的所有更新
// 都更新到这个账户的存储Trie上面去，注意这里的存储Trie并不是数据库中的Trie，而是在
// 内存中的这个账户的Trie，这么做的目的是，在之后的交易中需要获得这个账户最新的状态，
// 所以需要将账户在内存中更新
func (s *stateObject) updateTrie() (Trie, error) {
	// Short circuit if nothing was accessed, don't trigger a prefetcher warning
	if len(s.uncommittedStorage) == 0 {
		// Nothing was written, so we could stop early. Unless we have both reads
		// and witness collection enabled, in which case we need to fetch the trie.
		// 如果没有任何未提交的更新，没访问过任何storage或者没有状态见证，直接返回
		if s.db.witness == nil || len(s.originStorage) == 0 {
			return s.trie, nil
		}
	}
	// Retrieve a pretecher populated trie, or fall back to the database. This will
	// block until all prefetch tasks are done, which are needed for witnesses even
	// for unmodified state objects.
	// 尝试从预取器中取当前账户的Trie，如果取到了，直接使用，如果没取到，从数据库加载Trie
	// prefetcher只是一个优化工具，有他就用他，没有就不用，不用也不影响数据管理，就是慢点儿
	tr := s.getPrefetchedTrie()
	if tr != nil {
		// Prefetcher returned a live trie, swap it out for the current one
		s.trie = tr
	} else {
		// Fetcher not running or empty trie, fallback to the database trie
		var err error
		tr, err = s.getTrie()
		if err != nil {
			s.db.setError(err)
			return nil, err
		}
	}
	// Short circuit if nothing changed, don't bother with hashing anything
	// Trie加载后，如果没有变更，则直接返回
	if len(s.uncommittedStorage) == 0 {
		return s.trie, nil
	}
	// Perform trie updates before deletions. This prevents resolution of unnecessary trie nodes
	// in circumstances similar to the following:
	//
	// Consider nodes `A` and `B` who share the same full node parent `P` and have no other siblings.
	// During the execution of a block:
	// - `A` is deleted,
	// - `C` is created, and also shares the parent `P`.
	// If the deletion is handled first, then `P` would be left with only one child, thus collapsed
	// into a shortnode. This requires `B` to be resolved from disk.
	// Whereas if the created node is handled first, then the collapse is avoided, and `B` is not resolved.
	var (
		deletions []common.Hash
		used      = make([]common.Hash, 0, len(s.uncommittedStorage))
	)
	// 开始处理更新
	for key, origin := range s.uncommittedStorage {
		// Skip noop changes, persist actual changes
		// 通过uncommittedStorage把key的原始值拿到，通过pendingStorage把key的新值拿到
		value, exist := s.pendingStorage[key]
		// 如果原值等于新值，跳过，其实这种情况不会出现，因为在finalize的时候，如果新旧值相同的话，
		// 那么就会把这个键值对在uncommittedStorage中删除，这里的代码可以看作是多重防护，这里也显示是Error
		if value == origin {
			log.Error("Storage update was noop", "address", s.address, "slot", key)
			continue
		}
		// 如果一个元素存在于uncommittedStorage中，但是却不存在于pendingStorage中，是逻辑错误的，所以需要报错
		// 进入uncommittedStorage是比较严格的，一些情况下，里面的元素会被删除，比如新旧值一样，但是
		// pendingStorage是不轻易删除的，所以这种情况是逻辑错误的，需要报错
		if !exist {
			log.Error("Storage slot is not found in pending area", s.address, "slot", key)
			continue
		}
		if (value != common.Hash{}) {
			// 更新Trie，注意这是在内存中的Trie
			if err := tr.UpdateStorage(s.address, key[:], common.TrimLeftZeroes(value[:])); err != nil {
				s.db.setError(err)
				return nil, err
			}
			// 更新统计
			s.db.StorageUpdated.Add(1)
		} else {
			// 如果值是空值，那么就准备删除这个键值对
			deletions = append(deletions, key)
		}
		// Cache the items for preloading
		// 记录用过的key，之后传给预取器，让他加载好，为以后的交易提供便利
		used = append(used, key) // Copy needed for closure
	}
	// 删除value为空的键值对
	for _, key := range deletions {
		if err := tr.DeleteStorage(s.address, key[:]); err != nil {
			s.db.setError(err)
			return nil, err
		}
		// 更新统计
		s.db.StorageDeleted.Add(1)
	}
	if s.db.prefetcher != nil {
		// 这一步是告诉prefetcher实际使用了哪些键值对，让他和提前预取的比较一下，
		// 进而改进预取策略，这一步并不会把这些使用过的键值对加载到prefetcher中，
		// 这些键值对已经更新到Trie上了
		s.db.prefetcher.used(s.addrHash, s.data.Root, nil, used)
	}
	// 将所有变更写入Trie之后，清空uncommittedStorage
	s.uncommittedStorage = make(Storage) // empties the commit markers
	return tr, nil
}

// updateRoot flushes all cached storage mutations to trie, recalculating the
// new storage trie root.
// 把所有的变更都更新到存储树，然后重新计算树的根哈希，赋值给"主外"的账户实例
func (s *stateObject) updateRoot() {
	// Flush cached storage mutations into trie, short circuit if any error
	// is occurred or there is no change in the trie.
	tr, err := s.updateTrie()
	if err != nil || tr == nil {
		return
	}
	// 这个哈希算法是由实现Trie接口的实例实现的
	s.data.Root = tr.Hash()
}

// commitStorage overwrites the clean storage with the storage changes and
// fulfills the storage diffs into the given accountUpdate struct.
func (s *stateObject) commitStorage(op *accountUpdate) {
	var (
		// 创建一个用于计算哈希的实例
		buf = crypto.NewKeccakState()
		// 这是一个只作用于当前方法的匿名函数，作为工具函数来使用，一般用来处理小任务
		// 在这里这个方法用来将一个哈希值编码成RLP格式
		encode = func(val common.Hash) []byte {
			if val == (common.Hash{}) {
				return nil
			}
			blob, _ := rlp.EncodeToBytes(common.TrimLeftZeroes(val[:]))
			return blob
		}
	)
	// 开始处理等待提交的变更
	for key, val := range s.pendingStorage {
		// Skip the noop storage changes, it might be possible the value
		// of tracked slot is same in originStorage and pendingStorage
		// map, e.g. the storage slot is modified in tx_a and then reset
		// back in tx_b.
		// 和原值一样的跳过
		if val == s.originStorage[key] {
			continue
		}
		// 得到key的哈希值，之前提到过，storage会根据key的哈希值来确定值的位置
		hash := crypto.HashData(buf, key[:])
		// 这里的op是一个accountUpdate类型，我的理解是这个类型是专门为了更新账户使用的
		if op.storages == nil {
			op.storages = make(map[common.Hash][]byte)
		}
		// 这是关键的一步，就是向这个op实例中保存键值对，而保存的键就是key的哈希值，
		// 而值是value被RLP编码之后的值，这里说明了storage是如何保存键值对的
		op.storages[hash] = encode(val)

		if op.storagesOriginByKey == nil {
			op.storagesOriginByKey = make(map[common.Hash][]byte)
		}
		// op.storagesOrigin保存的键还是这个key的哈希值，但是值是这个键的原始值的RLP格式，
		// 也就是说op.storages存新值，op.storagesOrigin存原始值，通过这样的方式，
		// 将当前的stateObject实例中关于storage的变更，从stateObject复制到了accountUpdate
		// 实例中了，我觉得这是为了之后释放这个stateObject，给下一个账户使用做准备
		if op.storagesOriginByHash == nil {
			op.storagesOriginByHash = make(map[common.Hash][]byte)
		}
		origin := encode(s.originStorage[key])
		op.storagesOriginByKey[key] = origin
		op.storagesOriginByHash[hash] = origin

		// Overwrite the clean value of storage slots
		// 将originStorage，也就是原始值修改成新值，也就是从现在开始，新值就成为原始值了
		s.originStorage[key] = val
	}
	// 将pendingStorage清空
	s.pendingStorage = make(Storage)
}

// commit obtains the account changes (metadata, storage slots, code) caused by
// state execution along with the dirty storage trie nodes.
//
// Note, commit may run concurrently across all the state objects. Do not assume
// thread-safe access to the statedb.
// 这个commit的作用，我觉得是将当前这个账户中的变更，统一复制到对应的accountUpdata实例中，
// 这个accountUpdate实例，就是专门用来接收变更的，当accountUpdate实例接收完变更之后，
// 当前的stateObject就要进入新状态了，进入新状态的意思就是让新的值成为原始值，
// 因为有可能后续的交易还会访问这个账户，需要这个账户的状态是最新的，才符合实际情况，
// 相当于accountUpdate暂时把变更存起来，等到所有交易都完成之后，再通过stateDB的commit方法，
// 把accountUpdate中的变更都存入数据库中
// 这里思考一个问题，就是为什么一定要把变更存入到accountUpdate中，不存入的话，
// 当前的stateObject也是最新状态，就直接用stateObject不可以吗？
// 答案是为了事务隔离，在区块中，每个交易都是独立的，如果后面的交易在被修改的内容上再做修改的话，
// 如果后面的交易需要回滚，那么就很难恢复了，而对于每一笔交易，都会为被修改的账户建立一个
// accountUpdate实例，一个账户如果在多个交易中存在，那也每个交易都有一个，这样会让回滚变得容易，
// 那个交易失败了，直接把那个交易的accountUpdate删除就可以了
func (s *stateObject) commit() (*accountUpdate, *trienode.NodeSet, error) {
	// commit the account metadata changes
	// 就像之前说的，这个accountUpdate就是为了账户变更用的，这里声明一个
	op := &accountUpdate{
		address: s.address,
		// 将变更之后的账户变成精简版，然后RLP编码
		data: types.SlimAccountRLP(s.data),
	}
	if s.origin != nil {
		// 将变更之前的账户变成精简版，然后RLP编码
		op.origin = types.SlimAccountRLP(*s.origin)
	}
	// commit the contract code if it's modified
	// 如果代码被修改过，那么就声明一个op.code来记录
	if s.dirtyCode {
		op.code = &contractCode{
			hash: common.BytesToHash(s.CodeHash()),
			blob: s.code,
		}
		s.dirtyCode = false // reset the dirty flag
	}
	// Commit storage changes and the associated storage trie
	s.commitStorage(op)
	if len(op.storages) == 0 {
		// nothing changed, don't bother to commit the trie
		// 将账号的原始状态改为新状态，从现在开始，新状态就是原始状态了
		s.origin = s.data.Copy()
		return op, nil, nil
	}
	// 这里是更新在内存中的Trie，参数中的false表示不更新叶子节点，只更新结构节点，
	// 这是因为在调用这个方法之前，updateTrie方法已经把叶子节点都更新到Trie上面去了
	// 返回值root是更新之后的根哈希，nodes是所有被更新的节点
	root, nodes := s.trie.Commit(false)
	s.data.Root = root
	s.origin = s.data.Copy()
	return op, nodes, nil
}

// AddBalance adds amount to s's balance.
// It is used to add funds to the destination account of a transfer.
// returns the previous balance
// 添加balance
func (s *stateObject) AddBalance(amount *uint256.Int) uint256.Int {
	// EIP161: We must check emptiness for the objects such that the account
	// clearing (0,0,0 objects) can take effect.
	if amount.IsZero() {
		if s.empty() {
			// 为了防止被删除，空账户也要touch一下
			s.touch()
		}
		return *(s.Balance())
	}
	return s.SetBalance(new(uint256.Int).Add(s.Balance(), amount))
}

// SetBalance sets the balance for the object, and returns the previous balance.
func (s *stateObject) SetBalance(amount *uint256.Int) uint256.Int {
	prev := *s.data.Balance
	s.db.journal.balanceChange(s.address, s.data.Balance)
	s.setBalance(amount)
	return prev
}

func (s *stateObject) setBalance(amount *uint256.Int) {
	s.data.Balance = amount
}

func (s *stateObject) deepCopy(db *StateDB) *stateObject {
	obj := &stateObject{
		db:                 db,
		address:            s.address,
		addrHash:           s.addrHash,
		origin:             s.origin,
		data:               s.data,
		code:               s.code,
		originStorage:      s.originStorage.Copy(),
		pendingStorage:     s.pendingStorage.Copy(),
		dirtyStorage:       s.dirtyStorage.Copy(),
		uncommittedStorage: s.uncommittedStorage.Copy(),
		dirtyCode:          s.dirtyCode,
		selfDestructed:     s.selfDestructed,
		newContract:        s.newContract,
	}
	if s.trie != nil {
		obj.trie = mustCopyTrie(s.trie)
	}
	return obj
}

//
// Attribute accessors
//

// Address returns the address of the contract/account
func (s *stateObject) Address() common.Address {
	return s.address
}

// Code returns the contract code associated with this object, if any.
func (s *stateObject) Code() []byte {
	if len(s.code) != 0 {
		return s.code
	}
	if bytes.Equal(s.CodeHash(), types.EmptyCodeHash.Bytes()) {
		return nil
	}
	code, err := s.db.reader.Code(s.address, common.BytesToHash(s.CodeHash()))
	if err != nil {
		s.db.setError(fmt.Errorf("can't load code hash %x: %v", s.CodeHash(), err))
	}
	if len(code) == 0 {
		s.db.setError(fmt.Errorf("code is not found %x", s.CodeHash()))
	}
	s.code = code
	return code
}

// CodeSize returns the size of the contract code associated with this object,
// or zero if none. This method is an almost mirror of Code, but uses a cache
// inside the database to avoid loading codes seen recently.
func (s *stateObject) CodeSize() int {
	if len(s.code) != 0 {
		return len(s.code)
	}
	if bytes.Equal(s.CodeHash(), types.EmptyCodeHash.Bytes()) {
		return 0
	}
	size, err := s.db.reader.CodeSize(s.address, common.BytesToHash(s.CodeHash()))
	if err != nil {
		s.db.setError(fmt.Errorf("can't load code size %x: %v", s.CodeHash(), err))
	}
	if size == 0 {
		s.db.setError(fmt.Errorf("code is not found %x", s.CodeHash()))
	}
	return size
}

func (s *stateObject) SetCode(codeHash common.Hash, code []byte) (prev []byte) {
	prev = slices.Clone(s.code)
	s.db.journal.setCode(s.address, prev)
	s.setCode(codeHash, code)
	return prev
}

func (s *stateObject) setCode(codeHash common.Hash, code []byte) {
	s.code = code
	s.data.CodeHash = codeHash[:]
	s.dirtyCode = true
}

func (s *stateObject) SetNonce(nonce uint64) {
	s.db.journal.nonceChange(s.address, s.data.Nonce)
	s.setNonce(nonce)
}

func (s *stateObject) setNonce(nonce uint64) {
	s.data.Nonce = nonce
}

func (s *stateObject) CodeHash() []byte {
	return s.data.CodeHash
}

func (s *stateObject) Balance() *uint256.Int {
	return s.data.Balance
}

func (s *stateObject) Nonce() uint64 {
	return s.data.Nonce
}

func (s *stateObject) Root() common.Hash {
	return s.data.Root
}
