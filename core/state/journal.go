// Copyright 2016 The go-ethereum Authors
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
	"fmt"
	"maps"
	"slices"
	"sort"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/holiman/uint256"
)

// 记录快照的列表，每个快照包含一个id，和在journal中的位置，这个位置其实就是entries列表中的index
type revision struct {
	id           int
	journalIndex int
}

// journalEntry is a modification entry in the state change journal that can be
// reverted on demand.
type journalEntry interface {
	// revert undoes the changes introduced by this journal entry.
	revert(*StateDB)

	// dirtied returns the Ethereum address modified by this journal entry.
	dirtied() *common.Address

	// copy returns a deep-copied journal entry.
	copy() journalEntry
}

// journal contains the list of state modifications applied since the last state
// commit. These are tracked to be able to be reverted in the case of an execution
// exception or request for reversal.
// 这个journal的工作原理是每当有状态变更的时候，都会追加到entries这个切片上面，追加的内容
// 包括旧的值，被修改的账户也会记录到dirties上面，交易开始前，通过snapshot来创建快照，
// 如果交易失败，就通过revert回滚。整个区块执行完毕之后，将变更commit到状态树
type journal struct {
	// 这个entries记录了所有的状态变更，包括余额，Nonce，存储和代码等
	entries []journalEntry // Current changes tracked by the journal
	// 记录被修改的和被访问的，也就是脏了的地址，和该账户被修改或者被访问的次数，感觉这个有点像AccessList，
	// 通过这个列表就可以快速知道被修改或者被访问的地址，注意，访问过的也算，journal比较严格，访问过就算
	// dirty，而state_object只有修改了才算dirty
	dirties map[common.Address]int // Dirty accounts and the number of changes
	// 记录快照的列表，每个快照包含一个id，和在journal中的位置
	validRevisions []revision
	// 快照ID
	nextRevisionId int
}

// newJournal creates a new initialized journal.
func newJournal() *journal {
	// 在这里，可以看到，在声明一个新的journal的时候，只声明了dirties这个map，但是
	// 别的却没写，这是因为在Go语言中，map类型的变量必须显式声明，写出来，但是这个结构
	// 中别的类型不声明，使用nil进行操作也不会报错，只有map类型必须要写出来声明
	return &journal{
		dirties: make(map[common.Address]int),
	}
}

// reset clears the journal, after this operation the journal can be used anew.
// It is semantically similar to calling 'newJournal', but the underlying slices
// can be reused.
// 将journal实例重置，这样可以复用内存
func (j *journal) reset() {
	// j.entries[:0]的意思是将原来的切片的长度重置为0，但是容量不变，
	// 同时，底层数据不会释放，但是不可访问
	// 这里拓展一下Go语言的切片，记住重要的一点，就是切片的底层是数组，切片只是在数组之上，
	// 加入了一些动态长度的方法而已。在切片的底层，有一个指针，指向了数组，然后有一个变量，
	// 叫做cap，用来表示容量，也就是这个数组的长度，这是切片能装入数据的极限，如果超过这个
	// 容量，就需要底层的数组扩容。然后切片还有一个变量，叫做长度len，这个变量是显示当前
	// 这个切片用到哪里了，真正被使用的部分，这里通过[:0]设置长度为0，其实就是把之前的数据
	// 都不用了，虽然没有删除，但是切片依靠长度这个变量，依然可以保证旧数据不会被访问到
	j.entries = j.entries[:0]
	j.validRevisions = j.validRevisions[:0]
	// 清空map，但是不重新分配内存
	clear(j.dirties)
	j.nextRevisionId = 0
}

// snapshot returns an identifier for the current revision of the state.
// 这里的validRevisions其实记录的就是一个列表，列表中每个元素都是一个revision对象，
// 在revision对象里面，记录的就是一个journal的index，所以，本质上，就是为journal
// 列表中的指定位置打个标记，起个名字，等到需要revert的时候，直接把journal列表
// 指定位置后面的一删除即可
func (j *journal) snapshot() int {
	id := j.nextRevisionId
	j.nextRevisionId++
	j.validRevisions = append(j.validRevisions, revision{id, j.length()})
	return id
}

// revertToSnapshot reverts all state changes made since the given revision.
// 回滚到指定的快照点
func (j *journal) revertToSnapshot(revid int, s *StateDB) {
	// Find the snapshot in the stack of valid snapshots.
	// 这里使用的是Go语言的二分查找法，第一个参数是搜索的长度，第二个参数是一个方法，
	// 用来返回是否满足条件，而这个搜索方法会通过返回的结果，来调整下一次的index
	// 最终的目的是找到列表中第一个满足这个条件的元素的index。在这里，和搜索指定值
	// 的思路不同，这是搜索的是大于等于，之所以这样做，是为了让搜索方法可以通过返回
	// 值来知道下一次应该选择更小的index，还是更大的index，所以使用大于是sort.Search
	// 的标准写法，如果找不到，就会返回搜索的列表的长度，表示没有找到。而这里要注意，
	// 这里并非是精确的搜索，这里找到的是第一个满足条件的最小索引，这里也没有规定一定要
	// 找到revid，而是规定的要找到大于等于revid的最小索引，所以，如果想要revid确定等于
	// 这个索引，也就是idx的值的话，还需要再做判断
	idx := sort.Search(len(j.validRevisions), func(i int) bool {
		return j.validRevisions[i].id >= revid
	})
	// 在这里，确保索引idx所表示的值必须要等于revid
	if idx == len(j.validRevisions) || j.validRevisions[idx].id != revid {
		panic(fmt.Errorf("revision id %v cannot be reverted", revid))
	}
	// 这个snapshot实际上就是journal列表中的index，从这开始截断即可完成回滚
	snapshot := j.validRevisions[idx].journalIndex

	// Replay the journal to undo changes and remove invalidated snapshots
	j.revert(s, snapshot)
	j.validRevisions = j.validRevisions[:idx]
}

// append inserts a new modification entry to the end of the change journal.
func (j *journal) append(entry journalEntry) {
	j.entries = append(j.entries, entry)
	if addr := entry.dirtied(); addr != nil {
		j.dirties[*addr]++
	}
}

// revert undoes a batch of journalled modifications along with any reverted
// dirty handling too.
func (j *journal) revert(statedb *StateDB, snapshot int) {
	// 从后往前，把journal中的entries里面的journalEntry实例一个个恢复，直到snapshot点
	for i := len(j.entries) - 1; i >= snapshot; i-- {
		// Undo the changes made by the operation
		// StateDB实例记录了更新之后的状态，所以需要回滚的话，就需要把这些更新之后状态
		// 根据journalEntry实例里面记录的旧值给恢复成初始值，这一步就是真正的回滚操作
		j.entries[i].revert(statedb)

		// Drop any dirty tracking induced by the change
		// 把当前这个entry脏到的地址拿出来，因为要回滚，所以把j.dirties中这个地址的
		// 被脏次数减一，如果减成0了，那么就从j.dirties中删除
		if addr := j.entries[i].dirtied(); addr != nil {
			if j.dirties[*addr]--; j.dirties[*addr] == 0 {
				delete(j.dirties, *addr)
			}
		}
	}
	// 将snapshot之后的状态都删除，完成回滚
	j.entries = j.entries[:snapshot]
}

// dirty explicitly sets an address to dirty, even if the change entries would
// otherwise suggest it as clean. This method is an ugly hack to handle the RIPEMD
// precompile consensus exception.
func (j *journal) dirty(addr common.Address) {
	j.dirties[addr]++
}

// length returns the current number of entries in the journal.
func (j *journal) length() int {
	return len(j.entries)
}

// copy returns a deep-copied journal.
func (j *journal) copy() *journal {
	entries := make([]journalEntry, 0, j.length())
	for i := 0; i < j.length(); i++ {
		entries = append(entries, j.entries[i].copy())
	}
	return &journal{
		entries:        entries,
		dirties:        maps.Clone(j.dirties),
		validRevisions: slices.Clone(j.validRevisions),
		nextRevisionId: j.nextRevisionId,
	}
}

func (j *journal) logChange(txHash common.Hash) {
	j.append(addLogChange{txhash: txHash})
}

func (j *journal) createObject(addr common.Address) {
	j.append(createObjectChange{account: addr})
}

func (j *journal) createContract(addr common.Address) {
	j.append(createContractChange{account: addr})
}

func (j *journal) destruct(addr common.Address) {
	j.append(selfDestructChange{account: addr})
}

func (j *journal) storageChange(addr common.Address, key, prev, origin common.Hash) {
	j.append(storageChange{
		account: addr,
		key:     key,
		// 这里有两个原始值，prev是指当前交易前的原始值，而origin指的是当前区块前的原始值
		// 这是针对不同级别的回滚的时候所用到的值，如果是交易失败，就回滚到较以前，
		// 如果是区块重组，那么整个区块都需要回滚，此时就需要用到origvalue一次回滚到区块初始值
		prevvalue: prev,
		origvalue: origin,
	})
}

func (j *journal) transientStateChange(addr common.Address, key, prev common.Hash) {
	j.append(transientStorageChange{
		account:  addr,
		key:      key,
		prevalue: prev,
	})
}

func (j *journal) refundChange(previous uint64) {
	j.append(refundChange{prev: previous})
}

func (j *journal) balanceChange(addr common.Address, previous *uint256.Int) {
	j.append(balanceChange{
		account: addr,
		prev:    previous.Clone(),
	})
}

func (j *journal) setCode(address common.Address, prevCode []byte) {
	j.append(codeChange{
		account:  address,
		prevCode: prevCode,
	})
}

func (j *journal) nonceChange(address common.Address, prev uint64) {
	j.append(nonceChange{
		account: address,
		prev:    prev,
	})
}

// 这个方法记录在交易的时候被访问过的地址
func (j *journal) touchChange(address common.Address) {
	j.append(touchChange{
		account: address,
	})
	// 这里的ripemd是以太坊的预编译地址，就是写好的，供大家用的，这里可以发现，刻意的
	// 多加了一次这个地址的dirty，这是为了在回滚的时候，一些没有被访问的空账户可能会被清理掉，
	// 而多加一次，可以防止预编译账户不被错误清理。再拓展一下，这是只是针对了0x03这一个预编译
	// 合约，而对别的预编译合约却没有多加，这是因为EVM对于别的预编译合约正确标记了，会自动处理，
	// 但是这个0x03没有被处理，所以通过多加一次的方式来保证不被删除
	if address == ripemd {
		// Explicitly put it in the dirty-cache, which is otherwise generated from
		// flattened journals.
		j.dirty(address)
	}
}

func (j *journal) accessListAddAccount(addr common.Address) {
	j.append(accessListAddAccountChange{addr})
}

func (j *journal) accessListAddSlot(addr common.Address, slot common.Hash) {
	j.append(accessListAddSlotChange{
		address: addr,
		slot:    slot,
	})
}

type (
	// Changes to the account trie.
	createObjectChange struct {
		account common.Address
	}
	// createContractChange represents an account becoming a contract-account.
	// This event happens prior to executing initcode. The journal-event simply
	// manages the created-flag, in order to allow same-tx destruction.
	createContractChange struct {
		account common.Address
	}
	selfDestructChange struct {
		account common.Address
	}

	// Changes to individual accounts.
	balanceChange struct {
		account common.Address
		prev    *uint256.Int
	}
	nonceChange struct {
		account common.Address
		prev    uint64
	}
	storageChange struct {
		account   common.Address
		key       common.Hash
		prevvalue common.Hash
		origvalue common.Hash
	}
	codeChange struct {
		account  common.Address
		prevCode []byte
	}

	// Changes to other state values.
	refundChange struct {
		prev uint64
	}
	addLogChange struct {
		txhash common.Hash
	}
	touchChange struct {
		account common.Address
	}

	// Changes to the access list
	accessListAddAccountChange struct {
		address common.Address
	}
	accessListAddSlotChange struct {
		address common.Address
		slot    common.Hash
	}

	// Changes to transient storage
	transientStorageChange struct {
		account       common.Address
		key, prevalue common.Hash
	}
)

func (ch createObjectChange) revert(s *StateDB) {
	delete(s.stateObjects, ch.account)
}

func (ch createObjectChange) dirtied() *common.Address {
	return &ch.account
}

func (ch createObjectChange) copy() journalEntry {
	return createObjectChange{
		account: ch.account,
	}
}

func (ch createContractChange) revert(s *StateDB) {
	s.getStateObject(ch.account).newContract = false
}

func (ch createContractChange) dirtied() *common.Address {
	return nil
}

func (ch createContractChange) copy() journalEntry {
	return createContractChange{
		account: ch.account,
	}
}

func (ch selfDestructChange) revert(s *StateDB) {
	obj := s.getStateObject(ch.account)
	if obj != nil {
		obj.selfDestructed = false
	}
}

func (ch selfDestructChange) dirtied() *common.Address {
	return &ch.account
}

func (ch selfDestructChange) copy() journalEntry {
	return selfDestructChange{
		account: ch.account,
	}
}

var ripemd = common.HexToAddress("0000000000000000000000000000000000000003")

func (ch touchChange) revert(s *StateDB) {
}

func (ch touchChange) dirtied() *common.Address {
	return &ch.account
}

func (ch touchChange) copy() journalEntry {
	return touchChange{
		account: ch.account,
	}
}

func (ch balanceChange) revert(s *StateDB) {
	s.getStateObject(ch.account).setBalance(ch.prev)
}

func (ch balanceChange) dirtied() *common.Address {
	return &ch.account
}

func (ch balanceChange) copy() journalEntry {
	return balanceChange{
		account: ch.account,
		prev:    new(uint256.Int).Set(ch.prev),
	}
}

func (ch nonceChange) revert(s *StateDB) {
	s.getStateObject(ch.account).setNonce(ch.prev)
}

func (ch nonceChange) dirtied() *common.Address {
	return &ch.account
}

func (ch nonceChange) copy() journalEntry {
	return nonceChange{
		account: ch.account,
		prev:    ch.prev,
	}
}

func (ch codeChange) revert(s *StateDB) {
	s.getStateObject(ch.account).setCode(crypto.Keccak256Hash(ch.prevCode), ch.prevCode)
}

func (ch codeChange) dirtied() *common.Address {
	return &ch.account
}

func (ch codeChange) copy() journalEntry {
	return codeChange{
		account:  ch.account,
		prevCode: ch.prevCode,
	}
}

func (ch storageChange) revert(s *StateDB) {
	s.getStateObject(ch.account).setState(ch.key, ch.prevvalue, ch.origvalue)
}

func (ch storageChange) dirtied() *common.Address {
	return &ch.account
}

func (ch storageChange) copy() journalEntry {
	return storageChange{
		account:   ch.account,
		key:       ch.key,
		prevvalue: ch.prevvalue,
	}
}

func (ch transientStorageChange) revert(s *StateDB) {
	s.setTransientState(ch.account, ch.key, ch.prevalue)
}

func (ch transientStorageChange) dirtied() *common.Address {
	return nil
}

func (ch transientStorageChange) copy() journalEntry {
	return transientStorageChange{
		account:  ch.account,
		key:      ch.key,
		prevalue: ch.prevalue,
	}
}

func (ch refundChange) revert(s *StateDB) {
	s.refund = ch.prev
}

func (ch refundChange) dirtied() *common.Address {
	return nil
}

func (ch refundChange) copy() journalEntry {
	return refundChange{
		prev: ch.prev,
	}
}

func (ch addLogChange) revert(s *StateDB) {
	logs := s.logs[ch.txhash]
	if len(logs) == 1 {
		delete(s.logs, ch.txhash)
	} else {
		s.logs[ch.txhash] = logs[:len(logs)-1]
	}
	s.logSize--
}

func (ch addLogChange) dirtied() *common.Address {
	return nil
}

func (ch addLogChange) copy() journalEntry {
	return addLogChange{
		txhash: ch.txhash,
	}
}

func (ch accessListAddAccountChange) revert(s *StateDB) {
	/*
		One important invariant here, is that whenever a (addr, slot) is added, if the
		addr is not already present, the add causes two journal entries:
		- one for the address,
		- one for the (address,slot)
		Therefore, when unrolling the change, we can always blindly delete the
		(addr) at this point, since no storage adds can remain when come upon
		a single (addr) change.
	*/
	s.accessList.DeleteAddress(ch.address)
}

func (ch accessListAddAccountChange) dirtied() *common.Address {
	return nil
}

func (ch accessListAddAccountChange) copy() journalEntry {
	return accessListAddAccountChange{
		address: ch.address,
	}
}

func (ch accessListAddSlotChange) revert(s *StateDB) {
	s.accessList.DeleteSlot(ch.address, ch.slot)
}

func (ch accessListAddSlotChange) dirtied() *common.Address {
	return nil
}

func (ch accessListAddSlotChange) copy() journalEntry {
	return accessListAddSlotChange{
		address: ch.address,
		slot:    ch.slot,
	}
}
