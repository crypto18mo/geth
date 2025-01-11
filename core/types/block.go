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

// Package types contains data types related to Ethereum consensus.
package types

// 对于import，如果是Go的标准库，就是在Go/src路径下的，那么就全局可用，直接引用即可
import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"math/big"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/rlp"
	"github.com/ethereum/go-verkle"
)

// A BlockNonce is a 64-bit hash which proves (combined with the
// mix-hash) that a sufficient amount of computation has been carried
// out on a block.
// 以太坊PoW时代的类型，现在不用了
// 但是这里可以拓展一下，讨论一下Go语言的结构体类型，类型别名和变量
// 就用这个举例，分析一下下边三者的区别:
// type BlockNonce struct{}, type BlockNonce [8]byte，var BlockNonce [8]byte
// 第一个是一个结构体类型，底层结构是结构体，可以用来定义复杂的数据结构和方法
// 第二个是类型别名，也是一个新类型，底层结构是[8]type，可以定义自己的方法
// 第三个是声明变量，不能定义自己的方法，仅作为存储
// 在使用上，当需要定义比较复杂的结构的时候，就要用到第一种，就是Java的类
// 第二种更多的是在语义上，要在基础类型上建立新的方法，用第二种，就比如说，
// 我不仅要创建一个[8]byte类型的BlockNonce，我还要为这个类型添加一些方法，
// 这样，不仅看到这个类型的名字的时候，知道是做什么的，增加代码可读性，
// 还可以通过为这个类型添加方法，去拓展这个类型的用法
type BlockNonce [8]byte

// EncodeNonce converts the given integer to a block nonce.
func EncodeNonce(i uint64) BlockNonce {
	var n BlockNonce
	binary.BigEndian.PutUint64(n[:], i)
	return n
}

// Uint64 returns the integer value of a block nonce.
func (n BlockNonce) Uint64() uint64 {
	return binary.BigEndian.Uint64(n[:])
}

// MarshalText encodes n as a hex string with 0x prefix.
func (n BlockNonce) MarshalText() ([]byte, error) {
	return hexutil.Bytes(n[:]).MarshalText()
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (n *BlockNonce) UnmarshalText(input []byte) error {
	return hexutil.UnmarshalFixedText("BlockNonce", input, n[:])
}

// ExecutionWitness represents the witness + proof used in a verkle context,
// to provide the ability to execute a block statelessly.
// 这个结构提供了节点在没有完整状态下验证区块所需要的数据
// 无状态以太坊是一种改进方案，通过这个方案，节点不需要保存完整的状态数据
// 在验证交易和区块的时候，只需要见证数据，也就是下面这个结构的实例，即可完成验证
// 这种方法不依赖本地的世界树状态，状态的改变的证明由VerkelProof来保证
// 这种改进是巨大的，一方面是验证的效率提升，另一方面是，节点不再需要保存整个世界树的状态了
type ExecutionWitness struct {
	// 执行前后状态的差异，从pre-state到post-state
	StateDiff verkle.StateDiff `json:"stateDiff"`
	// Verkle树证明，这个Verkle树是Merkle树的改进，可以在没有兄弟节点的数据的情况下就做证明
	VerkleProof *verkle.VerkleProof `json:"verkleProof"`
}

// go generate是go语言自动生成代码的功能，下面的两行是为了自动生成针对Header对象的解析json和解析rlp的代码
// 这里思考一个问题，就是一个对象，如果他经常需要被保存和被传输的话，那么就需要涉及到序列化的操作。
// 在这里，就需要把Header对象变成json格式以便于存储和为其他程序访问，变成rlp以便于传输和共识验证
// 那么，因为对象有可能的变化，以及对象中比较多的变量，使得编写编解码的代码比较容易出错，
// 那能不能有一个功能，可以根据要编解码的对象中的标签，来自动生成编解码的代码？
// 答案是可以，go generate就是自动生成代码的功能，gencodec和rplgen就是要执行的程序
// 这其中，-type表示对象，-field-override表示如果字段被重写和拓展的话，是拓展哪个对象，这个对象会在之后详细探讨
// out就是生成的代码的文件
// 也就是说，在这里，go generate这个自动生成代码的功能，实现了为Header对象自动生成编解码代码的功能
// 之后可以看到，这个Header，也就是区块头，会频繁的被保存，传输，和其他程序所访问
// 所以，使用go generate来生成对象的编解码代码是与手动编写编解码代码相比更不易出错的方式
//go:generate go run github.com/fjl/gencodec -type Header -field-override headerMarshaling -out gen_header_json.go
//go:generate go run ../../rlp/rlpgen -type Header -out gen_header_rlp.go

// Header represents a block header in the Ethereum blockchain.
// 区块头，包含了区块的一些信息，用来描述这个区块
// 这个区块头非常重要，因为区块链技术是以区块作为一个基础结构的，而这个区块头就是对这个基础结构的描述
// 这两篇文章是解释区块头中的各个变量：
// https://www.geeksforgeeks.org/ethereum-block-structure/
// https://learnblockchain.cn/books/geth/part1/block.html
// type XXX struct这个go语言中的结构，可以理解成Java中的class，也就是一个类
// 但不同的是，go语言中只包含变量，方法是写在外面的，不在这个struct结构中
type Header struct {
	// 父区块哈希，通过这个值来表明前一个区块，通过这个值，也叫做哈希指针，就可以把区块串起来，形成区块链
	// 因为一旦父区块的内容被修改了，那么哈希值也一定会变化（除非是哈希碰撞），那么这个值不相等，就不会形成
	// 合法的区块链了，这样，就保证了区块链的防篡改性
	// 思考一个问题，如果两个区块，一个是旧的，另一个是最新的，他们的哈希值正好一样，那么要如何才能链接到正确的区块呢？
	// 以太坊已经对这个问题做了多重保险，虽然哈希碰撞概率很低，但是也不是没有可能，首先，人为构造哈希碰撞很难，
	// 只会发生于理论上，但即使发生了，以太坊在验证区块的时候，也会验证区块高度，父区块必须比当前区块的高度-1
	// TODO: 在验证区块的时候，还会验证其他规则，比如时间戳，难度等，保证链接到正确的父区块
	// 可以看一下新区块构建的时候的检查逻辑。总之，以太坊有完善的机制来处理父区块哈希碰撞的情况
	// 再思考一个问题，假设现在是高度10000，那么由于哈希碰撞，发现了在高度5000这个区块，即使改变里面的数据，哈希值
	// 依然没有变化，那么这个修改了内容的区块有可能替换旧的区块吗？
	// 答案是可能性接近为0，因为即使5000这个区块的值被修改了，但是在验证5001这个区块的时候，因为状态不一样了，
	// 所以, 状态树的根哈希，也就是Root就不一样了。这就使得5001的Root不同，那么之前的那个nonce也就不能用了
	// 这里再拓展一下，即使在后续的交易中，没有出现被修改的账户，也并不意味着后续的区块都是一样的。
	// 因为交易的修改，必然导致状态树，交易树和收据树的改变，这种改变也必然导致根哈希的改变
	// 所以，在5001高度的时候，虽然是同样的交易，但是由于树已经改变了，必然导致出现不同的哈希值
	// 要记得在节点中，是保存了完整的状态树的，两个不同的树，经过同样的交易，依然会产生不同的根哈希
	// 所以，要想5001成功，就需要继续修改5001区块，找到满足的nonce，并且他的ParentHash也必须是5000这个区块的哈希
	// 也就是说，需要修改到10000这个高度，才算真正的完成将5000这个区块的修改，否则，根据最长合法链的原则，只对5000
	// 这一个区块的修改，并不会形成共识。
	// 想要达成修改之前的区块内容的话，就需要非常大的计算资源，也就是常说的51%攻击，也就是要比现在所有其他人的算力都要多
	// 然后改变前面的区块的同时，再追上，超越当前的区块高度，才能实现这一目的。
	// 想要有那么多的算力，是非常难的，所以，只存在理论上的可能
	// 另外，只修改一个旧区块也没有意义，即使一个区块被修改了，后面的区块如果不修改的话，那我们依然用最新的，
	// 也就是修改前的状态来交易，所以，想要真正的实现对区块链的修改，就必须从旧的区块到最新的区块都修改才行
	// 而由于算力的制约，使得实现这一工作的可能性为0.
	// 所以，当出现这种情况的时候，根据最长合法链的原则，这个被修改的区块也不会被使用
	// 这个ParentHash的类型是common.Hash，这是一个32个字节的Keccak256哈希值
	// 这个Keccak256是一种加密哈希算法，是sha3的基础算法，他输出固定的256位，也就是32个字节，64个十六进制数字
	// 由于这个算法具备输出长度固定，抗碰撞性，防篡改性，以及高效性，使得这个算法在以太坊中被广泛使用
	// 在Header结构中就可以看到，计算Header的哈希值，就是对区块头的RLP编码取Keccak256得到的。
	// 此外，状态树Root,交易树TxHash，数据树ReceiptHash等Merkle树的根哈希值，也都是通过这个算法得到的
	// json标签和gencodec标签，就是为了上面的那个go:generate自动生成代码用的
	// json后面的是JSON在序列化和反序列化时候的键名
	// gencodec:"required"这个表示在JSON解码的时候，这个字段必须存在，这一逻辑在生成的代码中可以看到具体实现
	ParentHash common.Hash `json:"parentHash"       gencodec:"required"`
	// 这个UncleHash是以太坊在PoW时代的产物，他是为了记录那些没有被加入到最长合法链的那些合法叔父区块而声明的
	// 在以太坊转向PoS之后，因为不采用算力竞争，叔父区块本身已经不存在了，所以这个UncleHash也就失去了实际意义
	// 但是为了以太坊的向后兼容性，依然在Header中保留了这个变量，现在是一个固定的值，也就是空哈希值SHA3([])
	// 这里讲一下向后兼容性的意义，因为很多的第三方软件，他们在解析这个Header的时候，已经默认是必须要有这个UncleHash
	// 所以，如果因为这个值不需要了，就删除的话，会导致这些软件产生很多问题。基于此，对这个变量依然保留，而不删除
	// 这里拓展一下，简单讲一下PoW和PoS，PoW是算力竞争，由于网络延迟等因素，很可能一个矿工不知道另一个矿工已经挖到区块
	// 继续在同一高度挖矿，导致出现同一高度两个甚至多个合法区块的情况，那为了解决这个临时性分叉的问题，又同时要解决利益分配
	// 和激励快速合并等问题，PoW采用GHOST协议来处理这一问题。而PoS协议不是算力竞争，而是质押和验证，随机选择验证者，
	// 然后通过投票验证来证明新区块的合法性，这就使得不会产生PoW的叔父区块和临时性分叉问题了
	UncleHash common.Hash `json:"sha3Uncles"       gencodec:"required"`
	// 挖到这个区块的矿工地址，区块奖励会给到这个地址
	// 在PoS中，其实这个地址叫做区块提议者(Proposer)更合适，因为从PoS的机制来看，已经不存在矿工了
	// 在PoS中，是根据随机算法从质押的验证者中选择出区块提议者，在经过验证区块合法性验证后，奖励给到这个地址
	// 所以，这个地址其实现在交区块提议者更合适，但是为了向后兼容性，依然保留miner这个名字
	// 这里说一下以太坊的地址类型，长度是固定的20个字节
	// 如果是EOA账户，就是公钥取Keccak256哈希值的后20个字节
	// 如果是合约账户，就是创建者地址和交易nonce的RLP编码，取Keccak256哈希值的后20个字节
	// 这里拓展讲一下RLP编码，就记住这是一个序列化格式，方便传输数据就行了
	Coinbase common.Address `json:"miner"`
	// 这个Root是状态树在执行完这个区块中所有交易之后的根哈希
	// 以太坊的状态树是一棵MPT结构，他表示了整个以太坊中所有账户的状态
	// 这个值非常重要，以太坊又被成为一个由交易驱动的状态机，而这个状态机的当前状态就由这个根哈希来表示
	// 在所有账户状态中，只要有一点点不同，这个根哈希也会产生巨大的不同，所以这个值可以用来描述所有账户的一种状态，
	// 并且与所有账户的另一种状态做很好的区分，起到了防止篡改的功能，这是以太坊共识机制的形成基础
	// 通俗点说，就是我需要确保整个以太坊这个世界中的状态是没有一点点改变的，要怎么确保呢？就是使用这个MPT这个结构
	// 将所有账户取哈希，最后得到这个根哈希。而只要任意账户有一点点不同，那么这个根哈希就会有不同。而只要这个根哈希相同，
	// 就可以认为所有账户的状态都是完全一样的，不必每个账户都比较，只需要比较这个根哈希就可以了，达到快速验证的目的
	// 下面这个视频详细的描述了以太坊状态树是如何一步步被设计出来的：
	// https://www.bilibili.com/video/BV1Vt411X7JF/?p=16&share_source=copy_web&vd_source=df3799c6f2b9ee0208ee286c291041ee
	// 下面这个文章中的插图很好地描述了这个Root和状态树的关系，以及状态树中账户的结构
	// https://learnblockchain.cn/books/geth/part1/block.html
	Root common.Hash `json:"stateRoot"        gencodec:"required"`
	// 这个值是当前区块中所有交易形成的Merkle树的根哈希
	// 这个比较像比特币中的交易树，有了这个树，就可以快速的验证一笔交易是否存在于这个区块中
	// 与Root配合，Root保证了交易之后世界树状态的唯一性，而TxHash保证了交易数据的唯一性
	TxHash common.Hash `json:"transactionsRoot" gencodec:"required"`
	// 与交易树相似，收据树是将所有的交易执行的结果形成一棵Merkle树，然后这个ReceiptHash就是这个树的根哈希
	// 这个值保证了交易收据的唯一性，也可以快速验证一笔交易的执行结果是否存在于这个区块中
	// 拓展一下，交易收据对于观察区块中的交易到底发生了什么非常有帮助，里面包含了交易是否成功，Gas使用量，Logs等信息
	// 所以很多安全人员和Trader对这些数据都很感兴趣，有一个getBlockRecepits方法，就是专门取区块中所有交易的Receipts的
	ReceiptHash common.Hash `json:"receiptsRoot"     gencodec:"required"`
	// Bloom是一个2048位的布隆过滤器，用来快速检查一个事件日志(Event Logs)是否存在与区块中，同时存储空间也不多，
	// 只要这个事件是存在的话，一定不会漏掉，但缺点是存在误判
	// 简单来说，布隆过滤器就是先生成一个2048位的大数组，每个位置只有0或者1，
	// 然后将日志中的事件计算出需要占用哪几个位置，将相应的位置置1，对于每条日志，所有的Topics和Data都会被布隆过滤器使用
	// 比如，一个Transfer事件，这其中这个事件的方法的签名Transfer(address,address,uint256)，
	// from地址，to地址，和Data都会被布隆过滤器使用，更新到大数组中，其中Data存的是Data的哈希值再经过布隆过滤器计算后的值
	// 经过多个事件之后，一部分位置保持为0，一部分就变为1了。然后在查找的时候，就先把要查的日志计算出位置，然后去大数组去找，
	// 如果都是1，那么就证明有可能这个区块中存在这个事件，但如果有不是1的，那说明这个区块中一定不存在这个事件，以此来实现快速查找
	// 下面这个视频就是详细讲述布隆过滤器是如何使用的：
	// https://www.bilibili.com/video/BV1Vt411X7JF/?p=17&share_source=copy_web&vd_source=df3799c6f2b9ee0208ee286c291041ee
	Bloom Bloom `json:"logsBloom"        gencodec:"required"`
	// Difficulty是表示挖矿难度的，在以太坊转向PoS之后，这个值已经没有实际意义了
	// 因为以前挖矿，要设置挖矿难度，而PoS之后，是每12秒固定选出一个提议者来产生区块，不再需要挖矿，也就不再需要设置挖矿难度了
	// 这里可以拓展一下，关注一下这个类型，也就是*big.Int，先说Go语言的部分，也就是这个星号，这代表这个变量是一个指针类型
	// 我自己的理解，可以把指针类型理解为存储了一个门牌号，想知道这个门牌号后面的内容，就加上*即可，如果想知道一个变量的门牌号，
	// 就加上&即可，Go语言之所以这样设计，就是想显式的表明到底是值传递，还是引用传递，加上了星号，那就是要传递一个引用
	// 这样做的好处是，避免了花费内存去复制数据，直接使用原有的即可。在Go语言中，所有的传递，无论什么类型的，默认都是值传递，
	// 想要传递引用，就加上星号即可
	// 但这里需要思考一个问题，就是当进行引用传递的时候，也就是用带星号的这种变量的时候，一旦这个原始变量被修改了，
	// 那么再次引用这个变量的时候，就是修改之后的值，所以如果不希望引用修改之后的值的话，那么就是一个风险
	// Go语言对于这种情况叫做共享可变状态，所以，为了避免这种情况，就需要使用值复制，尤其是一些结构复杂的对象类型，
	// 就需要用到深复制，deepCopy，这个解决方法在以太坊中也有体现，就在这个block.go文件中就有体现
	// 回到这个*big.Int，这个类型的意思就是说：我这个变量存的不是一个值，而是一个指针，一个门牌号，真正的值在门牌号里面
	// 再拓展一下，如果想要使用Difficulty这个变量，有时候需要加星号，有时候是自动解引用，而不需要加星号，
	// 比如当前文件中的h.Difficulty.BitLen()，或者打印，fmt.Println(h.Difficulty)，就没有加*，
	// 但是在直接访问指针的值，修改值，或者作为参数传递的时候，就需要加上星号
	// 我个人的简单理解就是，当这个变量又被别的方法使用了，为了代码可读性，就不需要加，但是直接使用这个变量了，
	// 或者需要修改，和作为参数传递等比较重要且直接的场景的时候，就需要加星号
	// 再看big.Int这个类型，big是Go语言标准库中的包，用来表示任意精度的整数和浮点数
	// Go内置的类型是int64，最大就是9.2*10的18次方，但是在以太坊中，1ETH就是10的18次wei，所以Go默认的数字类型不能被使用，
	// 会溢出，所以，就需要使用big.Int
	Difficulty *big.Int `json:"difficulty"       gencodec:"required"`
	// Number表示区块高度，虽然在写注释的这一刻，区块高度只是一个8位数，但是为了高瞻远瞩，依然使用了big.Int
	Number *big.Int `json:"number"           gencodec:"required"`
	// GasLimit表示这个区块最大可消耗的Gas，通过这个值来限制一个区块中交易的数量
	// 这个值可以被动态调整的，也就是如果当前的区块中所消耗的Gas数量是超过这个Limit的一半的话，那么矿工就有权力去增加一点Limit
	// 反之，如果消耗的Gas数量小于Limit的一半的话，就可以减少这个Limit，当然，矿工有权力不做调整。
	// 这个调整的初衷，就是为了满足当前交易数量的需求，目标是gas的使用占用这个Limit的一半，用多了就把Limit增大些，用少了就减一些
	GasLimit uint64 `json:"gasLimit"         gencodec:"required"`
	// GasUsed表示当前区块所有交易所实际消耗的Gas总和
	// 这个值和上面提到的GasLimit搭配，就可以反应网络的拥堵情况，进而对应的调整GasLimit和BaseFee
	GasUsed uint64 `json:"gasUsed"          gencodec:"required"`
	// 当前区块生成的时间戳，现在是固定12秒，如果这个12秒没出块，那么就跳过，等下一个12秒再出块
	Time uint64 `json:"timestamp"        gencodec:"required"`
	// 一个字节数组，矿工可以写任意的数据，我觉得以后如果拓展的话，可以写一些额外的数据，然后由逻辑来解析，达到拓展功能的目的
	// 这里拓展一下，提到了矿工，其实以太坊在转向PoS之后，就不存在矿工了，而是提议者，由提议者来提交区块
	// 现在的以太坊，在挖矿，或者说生成区块的时候，有三种角色，提议者，构建者和验证者
	// 我理解的提议者，构建者和验证者的关系是这样的。就是在现在的以太坊中，只要质押足够的ETH，就可以成为验证者，质押的越多，
	// 就越有希望被随机算法选中，成为提议者。一旦被选中，成为提议者，那么就可以提交新区块，而此时，为了最大化他的收益，
	// 他不自己选择交易来组装区块，而是选择从专业的构建者那里取有最大收益的区块，提交区块，接受验证。比如Titan Builder和Beaverbuild
	// 接下来，验证者，也就是所有质押了ETH的账户，就可以开始验证这个区块的合法性，我觉得这个过程就是把这个区块中所有的交易都跑一遍，
	// 如果这些交易都成功执行，而且计算结果和构建者的结果一样，而且其他共识规则也合法，比如时间戳，GasLimit，BaseFee等，
	// 那么就表示这是一个合法的区块。然后验证者就开始投票，只要有2/3的投票超过，那么这个区块就可以上链
	// 这就是为什么现在在Etherscan上，出块的基本上都是Titan Builder和Beaverbuild这两家，其实他们不是提议者，而是构建者
	// 而且这两家在Etherscan的页面上，还有MEV Info的页面，来说明这个区块他们获得了多少MEV价值，以及转账记录
	// Extra是一个字节数组类型，最大长度是32个字节，但是在Etherscan中，有一些看起来是超过了32个字符，不过一些字符前面有Hex:字样，
	// 说明是十六进制，两个字符转换为一个字符，所以转换之后，就没有超过32个字节，比如https://etherscan.io/block/21547638
	Extra []byte `json:"extraData"        gencodec:"required"`
	// MixDigest是一个在挖矿过程中的中间结果，在PoW时期用于和Nonce配合，检验生成的Nonce是否满足难度要求
	// 在以太坊转向PoS之后，这个值失去了实际意义，为了向后兼容性，没有删除
	MixDigest common.Hash `json:"mixHash"`
	// 在PoW时期，这个Nonce就是矿工苦苦挖的值，挖到合适的Nonce，就是挖到了区块，在以太坊转向PoS之后，这个值失去了往日光辉
	Nonce BlockNonce `json:"nonce"`

	// BaseFee was added by EIP-1559 and is ignored in legacy headers.
	// BaseFee是区块Gas price的一部分，基础费用，是根据前一个区块的Gas使用情况来动态调整的，上面提到过，如果Gas的使用超过了GasLimit的一半，
	// 那么这个BaseFee就涨价，来降低人们的交易的欲望，反之，如果小于一半，就降价，来促进人们的交易，通过这样的方式来减少网络和Gas价格的波动
	// 区块产生的所有BaseFee是不会给到矿工手里的，而是会被燃烧掉，而区块中的小费，会给到矿工，或者叫做区块提议者手里
	// 这里BaseFee的类型是一个指针类型，这里拓展一下，nil比较类似null，在Go语言中，是一些复杂类型的默认值，指针，接口，映射等
	// 使用指针类型的好处是可以显式的表明这个值不存在，如果用big.Int，默认值是0，但是有可能这个Fee就是0，无法区分值不存在，还是值就是默认值
	// 这里的标签rlp是optional，表示在解码的时候，是允许不存在的，会将这个变量的值设置为nil，不会报错
	// 在标签中，也没有上面的gencodec:"required"标签，所以在解码JSON的时候，如果没有这个字段，那么直接忽略，也不会报错，
	// 这个逻辑可以在自动生成的代码gen_header_json.go中查看
	// 所以，一切的重点都在解码的部分，有可能会解码早期区块，不存在这个字段，由于没有gencodec的required，并且使用了rlp:optional
	// 使得解码早期区块不会报错，而且由于是指针类型，变量设置为nil，显式的表明这个值不存在
	// 这里再拓展一下，现在提议者的收益来自于区块的小费，协议层奖励和MEV的分成，现在没有区块奖励，所以在etherscan上，看到的区块奖励现在是0
	// 至于协议层的奖励，简单说就是质押总量越高，那么单个区块奖励就越低，而且区块提议者和参与验证的验证者都会得到奖励，
	// 这是一个动态计算的机制，而不是以前固定的2个ETH区块奖励
	BaseFee *big.Int `json:"baseFeePerGas" rlp:"optional"`

	// WithdrawalsHash was added by EIP-4895 and is ignored in legacy headers.
	// 这是一个记录所有Withdrawal的Merkle数的根哈希，Withdrawal是指验证者从质押协议中提取奖励或者本金
	// 这里拓展一下，提款这个操作，不是在EVM这一层执行的，而是在协议层直接执行的，是系统级别的操作
	// 但毕竟涉及到金额的转账，所以状态树也会同步更新，但是不消耗Gas，不是交易，直接把提款写入到提款的Merkle树中
	// 所以，以太坊发展到今天，之前所说的以太坊是一个由交易驱动的状态机，其实有点过时了，现在除了交易，还有提款，也会改变状态树的状态
	// 所有的退出质押的操作也是走提款这条通道，而非提交交易，验证者要想退出质押，就跟客户端提交推出请求，然后这个请求就会被放入提款队列中
	// 这个操作是不消耗Gas，不走交易，不走EVM的。协议层发布奖励也一样，直接生成提款记录，存入到Withdraws列表中
	// 当然这个提款操作也不是立即执行的，而是协议层来生成提款列表，交给矿工或者交提议者来放入区块中，
	// 这个列表不能被矿工修改，只由协议层决定。一个区块中现在最多有16笔提款
	// 在一个区块中，有可能存在多笔提款，但是收款人是同一个地址，只有ValidatorIndex不同，比如：
	// https://etherscan.io/txsBeaconWithdrawal?block=21552191
	// 这是因为同一个验证者有不同的验证者节点，通过ValidatorIndex将他们区分开，这样就能把奖励给到正确的人
	// 之所以这样做，是因为质押池也要收取一定的管理费，所以奖励先统一给到质押池的收款地址，之后再收取相应费用之后，再发送给验证者
	// 这里再拓展一下，就是提款的操作，其实是在信标链上完成的，而非是在以太坊主网上完成的。这里就需要说明一下信标链，以及和主网的关系
	// 在以太坊转向PoS之后，就产生了信标链。信标链负责以太坊的共识协议，管理验证者，比如余额什么的，也管理他们的加入与退出，也管理提议者
	// 我的理解就是原来挖矿形成共识那一套，现在统一放在信标链上来做。而主网是执行层，处理用户的交易与执行智能合约。
	// 之前说了，提款列表都是协议层生成的，其实就是信标链上完成的，因为奖励的分配和提款本身就是信标链协议的职责，他负责管理验证者的余额
	// 当这些提款列表被写入到区块中之后，执行层会根据提款记录来更新世界树的状态，之后会通过这个根哈希和世界树的根哈希做双重的验证
	// 现在以太坊的安全性，其实不在主网，而是在信标链，所以信标链也叫做共识层，主网是需要无条件相信信标链上的提款记录和交易信息等
	// 那共识层以前依靠PoW，现在依靠PoS共识协议，质押与验证这个流程，之前也提到过，通过这个协议来保证链的防篡改性
	// 而且，在以太坊转向PoS共识协议之后，51%攻击已经不再适用，需要超过2/3的总质押，才可以发动攻击，攻击成本更高了
	// 所以，现在以太坊其实是有四棵树，状态树，交易树，收据树和提款树
	WithdrawalsHash *common.Hash `json:"withdrawalsRoot" rlp:"optional"`

	// BlobGasUsed was added by EIP-4844 and is ignored in legacy headers.
	// BlobGasUsed是用来说明BlobGas的使用数量。这里需要说明一下Blob这个东西，这个blob和rollups技术有关
	// 在二层网络，打包了很多交易，然后这个blob，就是这些交易经过打包之后的数据包，然后这个数据包会上传到以太坊共识层，
	// 那么这些交易也就会被以太坊主网确认。然后这个数据不走EVM，EVM也不会处理这些数据，在二层网络已经计算过了，
	// 但是这些数据会作为这些交易的一个证据，去接受验证，通过这样，就将主网的计算压力转给了二层网络，这也是二层网络的存在目的之一
	// 这个数据包需要在共识层临时存储一段时间，所以需要收取一些费用，也就是blobGas的由来
	// 因为传输数据和存储所消耗的成本要比EVM执行交易少一些，所以Gas的定价不同，所以blobGas和主网的Gas定价是不同的
	// 通过etherscan可以发现，那些二层网络，比如Base等二层网络，他们在提交数据包之后，都会显示这个blob info
	// 这个值是通过EVM将区块中的交易都执行一遍之后计算得出的
	BlobGasUsed *uint64 `json:"blobGasUsed" rlp:"optional"`

	// ExcessBlobGas was added by EIP-4844 and is ignored in legacy headers.
	// 这个值表示实际使用的BlobGas超过设定值的部分，根据这个值来反应Blob的使用情况，进而调整BlobGas的价格，和BaseFee类似
	// 这个值是通过EVM将区块中的交易都执行一遍之后计算得出的
	ExcessBlobGas *uint64 `json:"excessBlobGas" rlp:"optional"`

	// ParentBeaconRoot was added by EIP-4788 and is ignored in legacy headers.
	// 这个值记录的是父信标链区块的哈希值，这个值和ParentHash的原理一样，就是将当前区块和信标链区块联系起来
	ParentBeaconRoot *common.Hash `json:"parentBeaconBlockRoot" rlp:"optional"`

	// RequestsHash was added by EIP-7685 and is ignored in legacy headers.
	// 这个EIP现在还没有上线，但是我觉得这应该是所有请求的Merkle树的根哈希值
	// 就好比交易树把所有交易组合成一棵树，这里就是把所有的请求组成一棵树，
	// 对于请求这个类型，我自己的理解就是一些系统级别的事情，而非应用层的转账，执行智能合约这种操作，
	// 比如跨链请求，Rollup批处理数据这种请求，以太坊希望这类操作也被记录下来，所以设计了这个变量
	RequestsHash *common.Hash `json:"requestsHash" rlp:"optional"`
}

// field type overrides for gencodec
// 这个类型是被gencodec使用的，go语言在自动编写json编解码的代码的时候，会把这些变量的类型转换成这个类中的类型
// 这么做的目的是为了方便变成json之后的存储，传输，阅读等，通过阅读编解码的代码可以发现，当变回go对象的时候，类型又变回去了
type headerMarshaling struct {
	// 这个*hexutil.Big是提供了对大整数的十六进制编码的支持，因为json不支持大整数，所以要把大整数变成十六进制字符串
	// 而使用指针类型，是因为Big是一个复杂类型，这样做可以节省内存空间
	Difficulty *hexutil.Big
	Number     *hexutil.Big
	GasLimit   hexutil.Uint64
	GasUsed    hexutil.Uint64
	Time       hexutil.Uint64
	Extra      hexutil.Bytes
	BaseFee    *hexutil.Big
	// gencodec有一个规则，就是如果在结构体中没有的字段，比如这个Hash，那么gencodec就寻找相同名字的方法，
	// 找到之后，gencodec会假定这个方法返回的值就是这个字段的值
	// 之所以不把Hash放在header结构中，是因为这个值是基于区块头其他的值取哈希得到的，是需要动态计算的，
	// 所以，在生成json的时候，其他值都确定了，此时就可以计算出这个值了
	// 这个值不能像header中的其他字段一样直接赋值，而是基于别的变量来决定的
	// 由于Hash没有在header结构中，所以在反序列化的时候，header结构是接收不到来自json的Hash值的
	// 所以这个值只是为了给到外部使用，比如etherscan可以直接显示这个值，不必自己算
	// 反序列化也不需要这个Hash这个值，可以自己算出来
	Hash          common.Hash `json:"hash"` // adds call to Hash() in MarshalJSON
	BlobGasUsed   *hexutil.Uint64
	ExcessBlobGas *hexutil.Uint64
}

// Hash returns the block hash of the header, which is simply the keccak256 hash of its
// RLP encoding.
// 取区块头在rlp编码之后的哈希值。对于rlp，记住这是将复杂的结构变成紧凑的字节数组的序列化方法就可以了
// go语言中，在方法名前面，还有一个括号，括号里面由类型的，就表示这个方法属于括号中的这个类型的实例
// 这里思考一个问题，就是为什么需要的是Header的指针类型，而不是值类型？这是因为，基本上结构体都比较复杂，
// 要修改的都是结构体本身的数据，所以使用指针类型，如果用了值类型，那么这个方法的形参会浅拷贝结构体，
// 使得原始数据无法被修改，所以，这里使用的是指针类型。当然，如果只想传值，那么也可以用值类型
func (h *Header) Hash() common.Hash {
	return rlpHash(h)
}

// 计算Header结构体占用内存的大小
// reflect.TypeOf(Header{})是Go语言的反射机制，在这里就是获取Header实例的类型信息
// Size()表示的是这个类型在内存中的大小
// 这里思考一个问题，就是在Header这个结构中，有一个变量叫Extra，它的类型是[]byte
// 那这是一个变长数组，那这个Size()要如何计算呢？
// 这个size方法其实只计算结构体本身的内存大小，而对于切片或者变长数组所占用的全部内存，是不计算的
// 在[]byte中，只存储了指针，长度和容量三个信息，是固定的大小，24个字节，相当于存储了一个仓库描述信息
// 而这些描述信息，是size方法所计算的。size方法只计算静态的数据，只计算在结构体编译的时候的内存布局
// 而这个Extra的底层数据，是在运行的时候才能确定的，是不计算在内的。而且，底层数据是存储在堆内存中，
// 这部分不计算在内。我的理解是，可以把结构体理解成一个框架，这个框架可能在生成实例的时候，根据填充的数据
// 的不同，最终的大小也不一样。但是，这个框架的大小是固定的，而且，在框架中，凡是栈内存的，都固定好了大小，
// 而对于引用类型，都是存储在堆内存中，而我们只存储引用类型在栈内存中的简介信息。
// 所以，只需要计算在栈内存的大小，即可计算出一个类型的框架的大小，
// 可以把这个size方法理解成计算的是一个类型的框架的大小
// 对于common.StorageSize，又是一个类型别名，type StorageSize float64，底层是float64
// 这里就是将size方法返回来的值转成StorageSize类型，然后赋值给headerSize
// 再拓展一下，headerSize是一个全局变量，在编译阶段，main方法执行前就确定好了，供其他方法使用
var headerSize = common.StorageSize(reflect.TypeOf(Header{}).Size())

// Size returns the approximate memory used by all internal contents. It is used
// to approximate and limit the memory consumption of various caches.
// 估算Header实例实际占用的内存
func (h *Header) Size() common.StorageSize {
	var baseFeeBits int
	// 因为BaseFee是后加的变量，所以这里先检查一下区块中是否有这个变量
	if h.BaseFee != nil {
		baseFeeBits = h.BaseFee.BitLen()
	}
	// 这里思考一个问题，就是Difficulty，Number和BaseFee这三项，本来他们就是在header中的变量，为什么还要单独在这里计算？
	// 这是因为，他们都是指针类型，所以headerSize在计算的时候，只关注框架，也就是只计算了他们指针所占的内存，
	// 而这里要计算区块实际占用的内存，是包括他们指向的堆内存的，所以，这里是把这三个变量所指的数据所占的内存也计算在内
	// 这三者返回的值都是位，所以除以8，得到字节数，然后和Extra，也就是字节数组的长度相加，转成StorageSize，
	// 再与之前计算好的headerSize，得到最终的区块所占的内存大小
	// 所以，通俗点说，指针就是门牌号，切片就是仓库简介，而只有基础类型，直接存在栈空间，不需要门牌号和仓库简介
	// 这里再思考一个问题，就是在header结构中，WithdrawalsHash的类型是*common.Hash，BlobGasUsed的类型是*uint64，
	// 他们也都是指针类型，但是为什么在这里他们指向的数据的长度就没有被计算呢？
	// 这是因为他们指向的底层结构决定的，WithdrawalsHash和BlobGasUsed他们分别指向common.Hash和uint64，是固定长度的，
	// 不计算影响不大，但是big.Int的底层结构中，存在一个切片[]Word，使得big.Int的长度可大可小的，有可能会很大，所以需要计算，
	// 这也是为什么，注释里面写这是对于内存使用的大致估计
	return headerSize + common.StorageSize(len(h.Extra)+(h.Difficulty.BitLen()+h.Number.BitLen()+baseFeeBits)/8)
}

// SanityCheck checks a few basic things -- these checks are way beyond what
// any 'sane' production values should hold, and can mainly be used to prevent
// that the unbounded fields are stuffed with junk data to add processing
// overhead
// 对区块做一些基本型的检查，包括区块高度需要是合理数字，挖矿难度不能过大，
// Extra信息不能超过100kB，BaseFee不能超过256位
// 节点通过这些检查来为接收到的区块做一个基本的判断，判断他们是否为一个合理的区块
func (h *Header) SanityCheck() error {
	if h.Number != nil && !h.Number.IsUint64() {
		return fmt.Errorf("too large block number: bitlen %d", h.Number.BitLen())
	}
	if h.Difficulty != nil {
		if diffLen := h.Difficulty.BitLen(); diffLen > 80 {
			return fmt.Errorf("too large block difficulty: bitlen %d", diffLen)
		}
	}
	if eLen := len(h.Extra); eLen > 100*1024 {
		return fmt.Errorf("too large block extradata: size %d", eLen)
	}
	if h.BaseFee != nil {
		if bfLen := h.BaseFee.BitLen(); bfLen > 256 {
			return fmt.Errorf("too large base fee: bitlen %d", bfLen)
		}
	}
	return nil
}

// EmptyBody returns true if there is no additional 'body' to complete the header
// that is: no transactions, no uncles and no withdrawals.
// 判断区块头是否是没有被body体数据更新过，需要同时满足没有交易，没有叔父区块，没有提款列表
func (h *Header) EmptyBody() bool {
	var (
		emptyWithdrawals = h.WithdrawalsHash == nil || *h.WithdrawalsHash == EmptyWithdrawalsHash
	)
	return h.TxHash == EmptyTxsHash && h.UncleHash == EmptyUncleHash && emptyWithdrawals
}

// EmptyReceipts returns true if there are no receipts for this header/block.
// 判断区块头是否没有收据树根哈希
func (h *Header) EmptyReceipts() bool {
	return h.ReceiptHash == EmptyReceiptsHash
}

// Body is a simple (mutable, non-safe) data container for storing and moving
// a block's data contents (transactions and uncles) together.
// 这个Body并不是使用在区块中的数据结构，而是为了方便统一处理和传输Body而封装的结构
type Body struct {
	// 区块中所有的交易
	Transactions []*Transaction
	// 以太坊转向PoS之后，叔父区块就不用了
	Uncles []*Header
	// 提款列表
	Withdrawals []*Withdrawal `rlp:"optional"`
}

// Block represents an Ethereum block.
//
// Note the Block type tries to be 'immutable', and contains certain caches that rely
// on that. The rules around block immutability are as follows:
//
//   - We copy all data when the block is constructed. This makes references held inside
//     the block independent of whatever value was passed in.
//
//   - We copy all header data on access. This is because any change to the header would mess
//     up the cached hash and size values in the block. Calling code is expected to take
//     advantage of this to avoid over-allocating!
//
//   - When new body data is attached to the block, a shallow copy of the block is returned.
//     This ensures block modifications are race-free.
//
//   - We do not copy body data on access because it does not affect the caches, and also
//     because it would be too expensive.
//
// 以太坊的区块类型
// 为了达到区块的不可变性，我的理解就是为了保持区块内容不轻易被修改，基于这个原则的区块内容访问机制
// 在创建区块和访问区块头的时候，都是深拷贝，也就是返回独立的数据，这样可以防止对原始数据的修改
// hash和size使用了atomic来保证线程安全
// 当有新的body data加入区块的时候，此时返回区块的浅拷贝，这个和WithBody()方法是相关的，
// 节点在接收一个区块的时候，并不是整体都接收，而是header和body分开传播，有可能先接收到区块头部，
// 此时就需要声明一个区块对象，然后在接收到这个区块的body之后，就需要为区块添加Body
// 而在添加Body的过程中，区块头是可以直接用的，所以，直接使用浅拷贝，得到header的引用，直接用
// 这里可以发现，其实header总是不可变，只要生成了之后，要么不动，要么浅拷贝直接用
// 所以，基于以上的方式，以太坊的区块达成了不可变性，创建区块，直接深拷贝，想看区块头，直接深拷贝
// 添加体数据的时候，直接返回区块浅拷贝，生成好的header直接用
// 总之，就是没有提供可以把原区块进行修改的机会，区块一旦生成，就没有机会修改了
// 这也是区块这个类型最本质的地方，数据访问只返回副本，没有提供修改原始数据的方法
// 这里拓展一下，就是关于Go语言的变量的可见性，不同于Java，没有public,private这样的修饰符
// Go语言是通过变量首字母大小写来规范可见性，小写的就是private，只有同一包的可见
// 大写的哪里都可见，相当于Public
// 我对于可见性的理解，是为了让编码人员清楚，这个变量是被哪个范围使用的，不要乱引用引发错误
// 而不是为了担心暴露变量给黑客什么的，代码都在自己手里，不必有这个担心
// 这里还需要注意一点，就是对于体数据，访问的时候，返回的是原始数据，也就是说，是可以修改的，
// 只不过即使可以修改，也不会影响区块链，因为header没有被修改，在验证的时候，修改的内容也不能形成共识
// 所以，我觉得是基于性能的考量，没有返回拷贝，而是直接返回了引用
type Block struct {
	// 区块头
	header *Header
	// 叔父区块，以太坊转向PoS之后就不用了
	uncles []*Header
	// 区块中所有的交易
	transactions Transactions
	// 区块中所有的提款
	withdrawals Withdrawals

	// witness is not an encoded part of the block body.
	// It is held in Block in order for easy relaying to the places
	// that process it.
	// 这是一个执行见证，我个人理解执行见证就是一个证明，证明交易被执行了
	// 这个执行见证不会被存储到链上，因为可以通过区块数据推导出来，所以没必要上链
	// 这里说明一下，就是当前这个Block结构和在链上的区块是不一样的，这个结构包含了更多的数据
	witness *ExecutionWitness

	// caches
	// atomic可以做到线程安全，这个hash和size都是计算出来的，如果多线程的话，
	// 有可能因为同时访问这个变量，而引起计算错误。有了这个atomic，只有执行完才允许其他线程访问
	// 这个hash保存的区块头的hash
	hash atomic.Pointer[common.Hash]
	// 区块的RLP编码的大小
	size atomic.Uint64

	// These fields are used by package eth to track
	// inter-peer block relay.
	// 下面两个变量是为了追踪区块在节点之间传播而声明的
	// 这个变量记录了节点收到这个区块的时间，这个时间和区块头中的区块生成时间可以做对比，计算出网络延迟
	ReceivedAt time.Time
	// 这个变量通常记录收到这个区块的节点，与区块中其他信息结合，就可以判断哪个节点连接速度块，
	// 哪个节点总收到包含很多垃圾交易的区块等，进而对节点做不同的处理，比如不连他之类的
	ReceivedFrom interface{}
}

// "external" block encoding. used for eth protocol, etc.
// 观察这个结构可以发现，这里面都是区块的核心内容，所以这个结构是为了将区块变成一种便于传输和序列化的结构，
// 也就是说，当本地节点需要处理区块的时候，就用block结构的实例，里面啥都有，当区块需要向其他节点传输，
// 就使用这个类型，只保留必要的数据。反之亦然，从广播接收到的区块也都是这种格式，收到后再转成block对象
// 节点都是互相平等的，发出去的是这种格式，和你平等的节点，包括自己的任何节点，收到的也一定是这种格式
type extblock struct {
	Header      *Header
	Txs         []*Transaction
	Uncles      []*Header
	Withdrawals []*Withdrawal `rlp:"optional"`
}

// NewBlock creates a new block. The input data is copied, changes to header and to the
// field values will not affect the block.
//
// The body elements and the receipts are used to recompute and overwrite the
// relevant portions of the header.
// 创建一个新的区块对象，接收新区块所需要的数据，包括一个header，包含交易列表，叔父区块列表和提款列表的Body，
// 收据列表和用于计算哈希的TrieHasher接口，返回一个区块对象
// 关于这个TrieHasher接口，因为要对很多Trie计算哈希，所以需要这样一个类型去做这个事情
func NewBlock(header *Header, body *Body, receipts []*Receipt, hasher TrieHasher) *Block {

	// 如果body是nil，那么就声明一个空的Body对象，这样可以避免之后访问body时空指针
	if body == nil {
		// 类型{}这种写法是一种直接初始化结构体的写法，里面的所有字段都设置为默认值，引用类型为nil
		// 而&类型{}就是这个实例的指针，在下面的代码中，body是一个Body类型的指针，所以是&Body{}
		body = &Body{}
	}
	// 声明几个局部变量，这几个变量的类型会根据赋值来自动确定类型，是Go语言的类型推断功能
	var (
		// 这个b就是新的区块实例，实例返回的时候，已经有了header
		b = NewBlockWithHeader(header)
		// 下面的这三个变量就是body的内容
		txs         = body.Transactions
		uncles      = body.Uncles
		withdrawals = body.Withdrawals
	)

	// 开始处理得到的数据
	// 这里思考一个问题，就是前面的NewBlockWithHeader方法已经将区块头传入到新的区块实例中了，
	// 但是为什么下面还是需要对区块头进行更新呢？这是因为NewBlockWithHeader方法传入的只是
	// 区块头的一些基础信息，比如区块高度，时间戳等，是不完整的，需要接下来根据body内容更新
	if len(txs) == 0 {
		// 当body中没有交易，也就是说当前区块中没有交易的时候，那么就直接把区块头中的交易哈希
		// 设置为已经计算好的哈希值，就是无交易的Merkle树的根哈希值
		// 因为TxHash是哈希类型，是32个字节定长的，所以是值类型，直接传递
		// 这里拓展一下Go语言的变量和方法的作用域
		// 可以看到，这个EmptyTxsHash并没有出现在当前的block.go文件中，而是出现在同一个包下的
		// hashs.go文件中，但是在这里可以直接引用。这是因为在Go语言中，无关文件，只关注包名，
		// 只要在同一个package下，那么这个包里面的所有变量和方法都是可以直接用的，连import都不需要
		// 而如果变量或者方法的首字母是大写的话，那么就表示可以被包外使用，其他包import即可
		// 用法就是包名.变量或者包名.方法。如果变量或者方法首字母是小写的，那么就只能在包内使用
		b.header.TxHash = EmptyTxsHash
	} else {
		// 根据交易列表，计算出交易Merkle树的根哈希
		// 这段代码Transactions(txs)，Go语言规定，如果两种变量的底层结构相同，也就是内存布局相同，
		// 那么他们就可以相互转换，这里Transactions和txs都是[]*Transaction类型，所以可以转换
		// 因为Transactions类型实现了DerivableList接口，所以将txs转换为Transactions类型
		b.header.TxHash = DeriveSha(Transactions(txs), hasher)
		// 创建一个类型为Transactions的，长度为txs的切片，已经初始化完毕，返回给b.transactions
		b.transactions = make(Transactions, len(txs))
		// 这里要注意，这里的复制，复制的都是*Transaction，也就是Transaction的指针，
		// 所以，这其实是一个引用复制，b.transactions中的指针指向的依然是原始的在堆内存中的实例
		// 这里可以思考一个问题，就是为什么对于区块中的内容，这个b.transactions，要做引用拷贝？
		// 这里b.transactions和txs，他们只是复制了那些Transaction实例的指针，是共享数据的，
		// 也就是说，区块的数据完全有可能被修改的，这是不符合区块不可变性的理念的，那为什么
		// 以太坊还要这么设计呢？我觉得是基于安全性和性能的平衡考虑，安全性，也就是这个不可变性，
		// 是可以通过之前计算并保存的交易树根哈希来保证的，而对于很多的交易，如果都深拷贝的话，
		// 会消耗性能，所以，在已经保证了安全性的前提下，为了性能，所以决定对交易做引用拷贝
		// 其实在这个文件的block类型的注释中，已经提到了，body体数据是不复制的，就是为了节省开销
		copy(b.transactions, txs)
	}

	// 计算收据树的根哈希
	// 根据收据计算出区块的布隆过滤器
	if len(receipts) == 0 {
		b.header.ReceiptHash = EmptyReceiptsHash
	} else {
		b.header.ReceiptHash = DeriveSha(Receipts(receipts), hasher)
		b.header.Bloom = CreateBloom(receipts)
	}

	// 计算叔父区块，现在叔父区块不用了，这部分略过
	if len(uncles) == 0 {
		b.header.UncleHash = EmptyUncleHash
	} else {
		b.header.UncleHash = CalcUncleHash(uncles)
		b.uncles = make([]*Header, len(uncles))
		for i := range uncles {
			b.uncles[i] = CopyHeader(uncles[i])
		}
	}

	// 处理提款列表
	if withdrawals == nil {
		// 如果是空的，那么就把header中的提款哈希标记为空
		b.header.WithdrawalsHash = nil
	} else if len(withdrawals) == 0 {
		// 如果是空切片，那么就直接指向定义好的EmptyWithdrawalsHash地址
		b.header.WithdrawalsHash = &EmptyWithdrawalsHash
		// 生成一个初始化过的提款列表实例
		b.withdrawals = Withdrawals{}
	} else {
		// 计算出提款列表的哈希值
		hash := DeriveSha(Withdrawals(withdrawals), hasher)
		b.header.WithdrawalsHash = &hash
		// 将提款列表浅拷贝到区块的提款列表中
		// 可以注意到，在复制transactions的时候，用的是copy()，而这里使用的是slices.Clone
		// 这个Clone方法是新版本出来的，更推荐使用，更简洁，分配内存和复制一行代码就可以了
		b.withdrawals = slices.Clone(withdrawals)
	}

	return b
}

// CopyHeader creates a deep copy of a block header.
// 对区块头的深拷贝，这样就不会修改原始数据了
func CopyHeader(h *Header) *Header {
	// h是一个Header的指针类型，此时加*，*h就是指这个指针所指的内容，也就是Header类型了
	// 所以，此时声明的cpy，就是一个Header类型，cpy就是*h的浅拷贝，他们不指向同一块内存
	// 作为浅拷贝，cpy是有自己独立的内存空间的，对于基础类型，是值复制，
	// 而对于指针类型和引用类型，是引用复制，cpy和*h是两个独立变量，但他们共享指针和引用类型
	// 比如说此时，当cpy:= *h之后，cpy.Difficulty和h.Difficulty是两个不同的指针，
	// 但是他们都指向同一个big.Int实例，就好比Java中两个栈内存中的变量指向同一块堆内存中的对象
	// 如果想指向新的对象，那么就要重新指，就好比下面的代码，cpy.Difficulty = new(big.Int)
	// 此时cpy.Difficylty就指向了新的对象，其实这么分析一下，Go和Java还是很相似的
	cpy := *h
	// 这里的new是Go内置的函数，用来分配内存，此时，new(big.Int)代码就分配了一块内存用来存储
	// 一个big.Int类型的值，然后返回其指针，注意，这是返回的是指针，现在cpy.Difficulty被赋值了这个指针
	// 也就是说，cpy.Difficulty是一个指向新创建的big.Int的指针，也上就是new的工作流程
	// new出来的，一定是指针，所以接收的那个变量，也一定是指针类型
	// 这个比较类似Java中的BigInteger difficulty = new BigInteger("0")
	// 这个if语句在判断条件之前有这个赋值操作，这是Go允许的，用分号分开就好
	if cpy.Difficulty = new(big.Int); h.Difficulty != nil {
		// 这个Set方法是*big.Int所拥有的，将鼠标悬浮在Difficylty上即可看到，就是一个设置值的操作
		// 但是注意这里不能写成cpy.Difficulty = h.Difficulty，这就不是值传递了，
		// 因为cpy.Difficulty和h.Difficulty是指针，也不能写成*cpy.Difficulty = *h.Difficulty
		// 这样就变成h.Difficulty所指向的那个堆对象被赋值给cpy.Difficulty了
		// 所以，先new一下，分配一块内存给cpy.Difficulty，再通过Set方法来传值，确保深拷贝
		cpy.Difficulty.Set(h.Difficulty)
	}
	if cpy.Number = new(big.Int); h.Number != nil {
		cpy.Number.Set(h.Number)
	}
	if h.BaseFee != nil {
		cpy.BaseFee = new(big.Int).Set(h.BaseFee)
	}
	if len(h.Extra) > 0 {
		// 这个make就类似于new，用来创建slice,map和channel，直接返回初始化之后的值，而不是指针
		// make之后，会直接根据长度来分配内存，然后把这个分配好的内存返回
		// make之后，无论其中的元素是值类型，还是引用类型，返回的永远不是指针
		// 可以看到，make的返回值就是Type，不是*Type，cpy.Extra也是[]byte，不是指针
		cpy.Extra = make([]byte, len(h.Extra))
		// 这个copy方法可以实现深拷贝，两个实例的数据是相互独立的
		// 这里要注意，不是所有的copy方法都是值拷贝，这里是值拷贝是因为复制的是byte，是基础类型
		copy(cpy.Extra, h.Extra)
	}
	if h.WithdrawalsHash != nil {
		// 这里需要注意，在Go语言中，确定好长度的数组是值类型，是值传递
		// Hash作为一个固定32个字节的字节数组，是可以直接赋值的，不需要类似big.Int的Set()来深拷贝
		// 这里需要注意一个问题，就是cpy.WithdrawalsHash是一个指针，想要让这个指针指向一个新的内存，
		// 那就必须新声明一个，然后因为是值类型，所以可以直接值传递
		// 如果没有cpy.WithdrawalsHash = new(common.Hash)这一行，那么此时cpy.WithdrawalsHash
		// 指向的依然是h.WithdrawalsHash这个堆内存，那么在执行下一行的时候，就会把
		// h.WithdrawalsHash这个堆内存中的值给修改掉，所以，一定要明白cpy.WithdrawalsHash
		// 是一个指针，想要他指向一个新的内存的话，就必须重新声明一个，所以这个new方法不可少
		cpy.WithdrawalsHash = new(common.Hash)
		*cpy.WithdrawalsHash = *h.WithdrawalsHash
	}
	if h.ExcessBlobGas != nil {
		cpy.ExcessBlobGas = new(uint64)
		*cpy.ExcessBlobGas = *h.ExcessBlobGas
	}
	if h.BlobGasUsed != nil {
		cpy.BlobGasUsed = new(uint64)
		*cpy.BlobGasUsed = *h.BlobGasUsed
	}
	if h.ParentBeaconRoot != nil {
		cpy.ParentBeaconRoot = new(common.Hash)
		*cpy.ParentBeaconRoot = *h.ParentBeaconRoot
	}
	if h.RequestsHash != nil {
		cpy.RequestsHash = new(common.Hash)
		*cpy.RequestsHash = *h.RequestsHash
	}
	return &cpy
}

// DecodeRLP decodes a block from RLP.
// 从RLP编码中得到区块信息，填充到传入的区块实例中
func (b *Block) DecodeRLP(s *rlp.Stream) error {
	// 先声明一个用于传输的临时区块类型，里面可以包含区块的核心内容
	var eb extblock
	// 获取rlp数据的大小，这个大小包括数据本身和RLP的长度前缀
	_, size, _ := s.Kind()
	// 解码rlp数据到临时区块实例eb中
	if err := s.Decode(&eb); err != nil {
		return err
	}
	// 将临时区块中的内容赋值到传入的正式区块实例中
	// 这里可以发现，他们其实不是深拷贝，这是因为这个eb是局部变量，只在这个方法中使用，
	// 方法完成之后就不用了，那么此时，这个b被赋值之后，这些指针只有传入的区块持有，
	// 那么就相当于完成了对于区块不可变性的实现，因为这个临时区块实例没有了
	b.header, b.uncles, b.transactions, b.withdrawals = eb.Header, eb.Uncles, eb.Txs, eb.Withdrawals
	// 这里思考一个问题，就是为什么b.size不直接存储size，而是rlp.ListSize(size)？
	// 这是因为rlp.ListSize(size)是去除了RLP长度前缀之后真实数据大小，这是区块链认为的区块大小
	b.size.Store(rlp.ListSize(size))
	return nil
}

// EncodeRLP serializes a block as RLP.
// 将区块序列化为RLP格式
func (b *Block) EncodeRLP(w io.Writer) error {
	return rlp.Encode(w, &extblock{
		Header:      b.header,
		Txs:         b.transactions,
		Uncles:      b.uncles,
		Withdrawals: b.withdrawals,
	})
}

// Body returns the non-header content of the block.
// Note the returned data is not an independent copy.
// 返回一个区块的体数据，这里不是一个深拷贝，原因之前也讨论过，
// 在区块头保证了安全性的前提下，为了性能，使用浅拷贝
func (b *Block) Body() *Body {
	return &Body{b.transactions, b.uncles, b.withdrawals}
}

// Accessors for body data. These do not return a copy because the content
// of the body slices does not affect the cached hash/size in block.

func (b *Block) Uncles() []*Header          { return b.uncles }
func (b *Block) Transactions() Transactions { return b.transactions }
func (b *Block) Withdrawals() Withdrawals   { return b.withdrawals }

func (b *Block) Transaction(hash common.Hash) *Transaction {
	// Go语言中循环数组的方法，前面返回的是index，后面是值
	for _, transaction := range b.transactions {
		if transaction.Hash() == hash {
			return transaction
		}
	}
	return nil
}

// Header returns the block header (as a copy).
// 为了区块的不可变性，返回的是副本，而不是原始数据的引用
// 这里就呼应了在Block结构中的注释，当访问header的时候，返回深拷贝
func (b *Block) Header() *Header {
	return CopyHeader(b.header)
}

// Header value accessors. These do copy!
// 访问区块头中的数据，都是深拷贝

func (b *Block) Number() *big.Int     { return new(big.Int).Set(b.header.Number) }
func (b *Block) GasLimit() uint64     { return b.header.GasLimit }
func (b *Block) GasUsed() uint64      { return b.header.GasUsed }
func (b *Block) Difficulty() *big.Int { return new(big.Int).Set(b.header.Difficulty) }
func (b *Block) Time() uint64         { return b.header.Time }

func (b *Block) NumberU64() uint64        { return b.header.Number.Uint64() }
func (b *Block) MixDigest() common.Hash   { return b.header.MixDigest }
func (b *Block) Nonce() uint64            { return binary.BigEndian.Uint64(b.header.Nonce[:]) }
func (b *Block) Bloom() Bloom             { return b.header.Bloom }
func (b *Block) Coinbase() common.Address { return b.header.Coinbase }
func (b *Block) Root() common.Hash        { return b.header.Root }
func (b *Block) ParentHash() common.Hash  { return b.header.ParentHash }
func (b *Block) TxHash() common.Hash      { return b.header.TxHash }
func (b *Block) ReceiptHash() common.Hash { return b.header.ReceiptHash }
func (b *Block) UncleHash() common.Hash   { return b.header.UncleHash }
func (b *Block) Extra() []byte            { return common.CopyBytes(b.header.Extra) }

func (b *Block) BaseFee() *big.Int {
	if b.header.BaseFee == nil {
		return nil
	}
	return new(big.Int).Set(b.header.BaseFee)
}

// 下面的两个方法，会返回区块头中变量的地址，
// 这里思考两个问题：
// 第一个问题是为什么可以直接返回区块头变量的地址，这暴露了区块头数据
// 第二个问题是为什么在区块头结构中，有的哈希值类型的变量，返回的是common.Hash，
// 而有的却是*common.Hash，也就是哈希类型的指针
// 对于第一个问题，就是为了性能考虑，而且安全性有共识机制来保证，且默认指针不被乱用
// 对于第二个问题，凡是用到*common.Hash的，都是以太坊后续升级新添加的，
// 是允许这个字段不存在的，所以用指针类型，因为如果这个值不存在的话，会返回nil，
// 就知道这个字段不存在，并且指针传递更节省资源

func (b *Block) BeaconRoot() *common.Hash   { return b.header.ParentBeaconRoot }
func (b *Block) RequestsHash() *common.Hash { return b.header.RequestsHash }

// 这里可以看到，上面的两个方法直接返回区块头的指针，但是下面的两个方法，却深拷贝了，
// 我觉得区别处理的原因还是为了性能，下面的ExcessBlobGas和BlobGasUsed返回的类型是
// *uint64，而这个类型占内存比较小，所以就深拷贝了
// 还有另一个原因，就是凡是返回哈希值的，都是为了做数据验证的，他们默认就是只读的，
// 但是excessBlobGas或者blobGasUsed是有可能在逻辑中被开发者拿来修改的，但是如果修改不好，
// 再加上多线程冲突可能导致的计算错误，可能会使得逻辑出错，所以要深拷贝
// 这里还要明白一点，在代码层面，对于代码故意的篡改是不防护的，因为共识机制使得即使在
// 本地节点对再做修改，其他节点也不会接收修改后的区块，在代码的防护设计上都是为了误操作，
// 所以就需要在性能和安全性上进行平衡。
// 总结下来，就是对于哈希值这种逻辑上只读的字段，就性能优先，返回指针，
// 而对于有可能需要参与业务逻辑而被修改的，就安全优先，深拷贝
func (b *Block) ExcessBlobGas() *uint64 {
	var excessBlobGas *uint64
	if b.header.ExcessBlobGas != nil {
		excessBlobGas = new(uint64)
		*excessBlobGas = *b.header.ExcessBlobGas
	}
	return excessBlobGas
}

func (b *Block) BlobGasUsed() *uint64 {
	var blobGasUsed *uint64
	if b.header.BlobGasUsed != nil {
		blobGasUsed = new(uint64)
		*blobGasUsed = *b.header.BlobGasUsed
	}
	return blobGasUsed
}

// ExecutionWitness returns the verkle execution witneess + proof for a block
func (b *Block) ExecutionWitness() *ExecutionWitness { return b.witness }

// Size returns the true RLP encoded storage size of the block, either by encoding
// and returning it, or returning a previously cached value.
// 返回区块在RLP编码之后的大小
func (b *Block) Size() uint64 {
	if size := b.size.Load(); size > 0 {
		return size
	}
	// 计数器，用于统计字节数
	c := writeCounter(0)
	// 这里注意，是&c，而不是c，这是因为在下面的代码中，是*writeCounter实现的Write方法，
	// 所以要用&c。在Go语言中，如果用值类型实现接口，可以用值或者指针赋值给接口，
	// 但是如果是用指针类型实现接口，就是这种，则必须只能用指针赋值给接口
	// 这里思考一个问题，就是什么对于值类型实现接口，就可以用值或者指针赋值给接口，
	// 但是用指针实现接口，就必须只能用指针赋值给接口？
	// 这是因为值类型不涉及到对原数据的修改，所以传值和传指针都行，对原数据是安全的
	// 但是如果是指针类型的实现接口，那么就涉及到对原数据的修改，那么此时就必须明确
	// 传的是指针，否则会让开发者误以为不会对原数据修改，这是一种安全措施
	// 另外一点，就是值类型如果自动变为指针类型，那么会为这个指针额外分配内存，
	// 造成额外的内存开销。原理是这样的，在为接口赋值的时候，如果输入的是值类型，
	// 而接收的是指针类型，就像writeCounter这种情况，那么，就需要为实例的指针，
	// 也就是&writeCounter找一个地方存起来，因为实现的方法中的参数是
	// *writeCounter是一个指针类型，那存在哪里呢？如果存在栈内存上，是不行的，
	// 因为栈内存在接口赋值之后，函数返回时，栈内存就被销毁了，所以这个指针不能存在栈上，
	// 销毁之后的状态叫做悬挂指针(Dangling Pointer)。所以，只能存在堆上，那么Go语言
	// 就会做一个叫做逃逸分析的时候，来决定把这个指针类型存在堆上，还是栈上。分析方法是
	// 如果这个变量除了在声明的那个方法里使用，还要返回给其他方法使用，就需要声明在堆上，
	// 否则就声明在栈上，这就叫逃逸分析。而分配到堆上，就会增加内存的消耗，所以，这就是
	// 为什么用指针实现的接口，必须只能用指针赋值给接口的原因
	rlp.Encode(&c, b)
	b.size.Store(uint64(c))
	return uint64(c)
}

// SanityCheck can be used to prevent that unbounded fields are
// stuffed with junk data to add processing overhead
// 对区块做基础性检查，其实就是对区块头做检查
func (b *Block) SanityCheck() error {
	return b.header.SanityCheck()
}

type writeCounter uint64

// 这里实现的其实并不是写的动作，写入的其实是字节的长度
// 而且，是用writeCounter的指针实现的Write这个方法，之所以用指针类型，是为了累加，
// 如果不传指针的话，每次都是值传递，就累加不到同一个内存地址的那个变量上了
func (c *writeCounter) Write(b []byte) (int, error) {
	*c += writeCounter(len(b))
	return len(b), nil
}

// 计算叔父区块的，现在不用了
func CalcUncleHash(uncles []*Header) common.Hash {
	if len(uncles) == 0 {
		return EmptyUncleHash
	}
	return rlpHash(uncles)
}

// CalcRequestsHash creates the block requestsHash value for a list of requests.
// 计算请求数据的哈希值
// TODO 但是这里没有更新到区块头RequestsHash字段上
func CalcRequestsHash(requests [][]byte) common.Hash {
	h1, h2 := sha256.New(), sha256.New()
	var buf common.Hash
	for _, item := range requests {
		if len(item) > 1 { // skip items with only requestType and no data.
			h1.Reset()
			// 这个Write方法就是不断的接收数据，并且更新内部的哈希状态
			// 这里就是把每个request求一个哈希值
			h1.Write(item)
			// Sum方法是返回最终的哈希值
			// 将求到的哈希值传入h2中，更新h2的哈希值状态
			// 这里h1.Sum(buf[:0])的意思是将h1的结果连存入，再返回，存入的地方是
			// buf[:0]，这个buf[:0]的意思是从buf的第0个位置开始存，长度是buf的长度，
			// 因为buf正好是Hash类型，所以存Hash，长度正好。然后同时，h1再把这个结果
			// 返回，这时候返回的值被h2.Write方法接住了。这里之所以要复用buf，就是因为
			// Sum方法需要返回这个值，如果不复用，那每次都声明内存去存储结果，消耗资源
			// 这个buf[:0]，可以理解成不会新建一个数组，但是在原数组的基础上，从第0个
			// 位置创建一个切片，长度为0，但是容量是32个字节，这里必须要从新定位第0个
			// 位置，否则Sum方法会在buf后面追加哈希值，这里的复用，其实就是把之前的值
			// 覆盖不用了，因为已经返回给h2了，已经被记录了
			h2.Write(h1.Sum(buf[:0]))
		}
	}
	// for循环之后，requests的哈希值都更新到了h2上，此时用Sum返回给buf，
	// 之前一直做缓存的buf，此时存的是真正的RequestsHash值
	h2.Sum(buf[:0])
	return buf
}

// NewBlockWithHeader creates a block with the given header data. The
// header data is copied, changes to header and to the field values
// will not affect the block.
// 新建一个区块实例，这个区块的区块头是从传入的地址中深拷贝过来的
func NewBlockWithHeader(header *Header) *Block {
	// 这里&Block{}这种写法就是在堆内存中声明出一个Block对象，然后再把这个对象的地址，
	// 也就是指针，return回去，所以返回类型就是*Block
	// 在这个Block对象中，除了header之外，都是默认值，而这个header是个指针，
	// 他指向的是CopyHeader(header)方法中生成出来的一个header，而这个header是通过
	// 浅拷贝传入的header生成的，不过由于引用类型都深拷贝了，所以都是独立数据
	// 通过以上的方法，达到了生成一个独立的区块，并且区块头也是深拷贝形参header的目的
	return &Block{header: CopyHeader(header)}
}

// WithSeal returns a new block with the data from b but the header replaced with
// the sealed one.
// 返回一个新区块，将区块头更新为传入的，sealed表示已经计算好的
// 有时候先建立区块，然后验证区块头，验证通过之后，将区块头更新到区块中，完成区块的组装
func (b *Block) WithSeal(header *Header) *Block {
	return &Block{
		header:       CopyHeader(header),
		transactions: b.transactions,
		uncles:       b.uncles,
		withdrawals:  b.withdrawals,
		witness:      b.witness,
	}
}

// WithBody returns a new block with the original header and a deep copy of the
// provided body.
// 返回一个新区块，复用区块头，但是使用新的体数据
func (b *Block) WithBody(body Body) *Block {
	block := &Block{
		header:       b.header,
		transactions: slices.Clone(body.Transactions),
		uncles:       make([]*Header, len(body.Uncles)),
		withdrawals:  slices.Clone(body.Withdrawals),
		// witness是见证数据，通常只读，为了性能，直接引用
		witness: b.witness,
	}
	for i := range body.Uncles {
		block.uncles[i] = CopyHeader(body.Uncles[i])
	}
	return block
}

// 返回一个新区块，使用替换过的执行见证，其余都是复用之前的区块
func (b *Block) WithWitness(witness *ExecutionWitness) *Block {
	return &Block{
		header:       b.header,
		transactions: b.transactions,
		uncles:       b.uncles,
		withdrawals:  b.withdrawals,
		witness:      witness,
	}
}

// Hash returns the keccak256 hash of b's header.
// The hash is computed on the first call and cached thereafter.
// 返回区块头的哈希值
func (b *Block) Hash() common.Hash {
	if hash := b.hash.Load(); hash != nil {
		return *hash
	}
	h := b.header.Hash()
	b.hash.Store(&h)
	return h
}

type Blocks []*Block

// HeaderParentHashFromRLP returns the parentHash of an RLP-encoded
// header. If 'header' is invalid, the zero hash is returned.
// 从RLP编码的header实例中提取并且返回父区块哈希值
func HeaderParentHashFromRLP(header []byte) common.Hash {
	// parentHash is the first list element.
	// 将数据split之后，第一个数据是列表
	// 然后列表中，第一个数据就是父区块哈希值
	// 这里可以看到header的结构，第一个就是ParentHash，
	// 序列化是有顺序的，所以反序列化的时候，第一个也是ParentHash
	listContent, _, err := rlp.SplitList(header)
	if err != nil {
		return common.Hash{}
	}
	parentHash, _, err := rlp.SplitString(listContent)
	if err != nil {
		return common.Hash{}
	}
	if len(parentHash) != 32 {
		return common.Hash{}
	}
	// 将字节数组转为Hash类型
	return common.BytesToHash(parentHash)
}
