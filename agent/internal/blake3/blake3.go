package blake3

// Чистый Go-порт BLAKE3 (reference_impl.c) без SIMD: хватает для чанков 64 КБ,
// держит агент без cgo. Однопоточный.

const (
	blockLen   = 64
	chunkLen   = 1024
	chunkShift = 10 // log2(chunkLen)

	flagChunkStart = 1 << 0
	flagChunkEnd   = 1 << 1
	flagParent     = 1 << 2
	flagRoot       = 1 << 3
)

var iv = [8]uint32{
	0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
	0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
}

var msgPerm = [16]uint8{2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8}

func rotr(x uint32, n uint) uint32 { return (x >> n) | (x << (32 - n)) }

func g(state *[16]uint32, a, b, c, d int, mx, my uint32) {
	state[a] = state[a] + state[b] + mx
	state[d] = rotr(state[d]^state[a], 16)
	state[c] = state[c] + state[d]
	state[b] = rotr(state[b]^state[c], 12)
	state[a] = state[a] + state[b] + my
	state[d] = rotr(state[d]^state[a], 8)
	state[c] = state[c] + state[d]
	state[b] = rotr(state[b]^state[c], 7)
}

func round(state *[16]uint32, m *[16]uint32) {
	g(state, 0, 4, 8, 12, m[0], m[1])
	g(state, 1, 5, 9, 13, m[2], m[3])
	g(state, 2, 6, 10, 14, m[4], m[5])
	g(state, 3, 7, 11, 15, m[6], m[7])
	g(state, 0, 5, 10, 15, m[8], m[9])
	g(state, 1, 6, 11, 12, m[10], m[11])
	g(state, 2, 7, 8, 13, m[12], m[13])
	g(state, 3, 4, 9, 14, m[14], m[15])
}

func compress(cv *[8]uint32, block *[16]uint32, counter uint64, bl uint32, flags uint32) [16]uint32 {
	state := [16]uint32{
		cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
		iv[0], iv[1], iv[2], iv[3],
		uint32(counter), uint32(counter >> 32), bl, flags,
	}
	m := *block
	for i := 0; i < 7; i++ {
		round(&state, &m)
		if i < 6 {
			var p [16]uint32
			for j := range p {
				p[j] = m[msgPerm[j]]
			}
			m = p
		}
	}
	for i := 0; i < 8; i++ {
		state[i] ^= state[i+8]
		state[i+8] ^= cv[i]
	}
	return state
}

func bytesToWords(block []byte) [16]uint32 {
	var out [16]uint32
	for i := range out {
		if i*4 >= len(block) {
			break
		}
		out[i] = uint32(block[i*4]) | uint32(block[i*4+1])<<8 | uint32(block[i*4+2])<<16 | uint32(block[i*4+3])<<24
	}
	return out
}

// output — состояние блока, из которого получается CV или финальные байты.
type output struct {
	cv      [8]uint32
	block   [16]uint32
	counter uint64
	bl      uint32
	flags   uint32
}

func (o *output) chainingValue() [8]uint32 {
	full := compress(&o.cv, &o.block, o.counter, o.bl, o.flags)
	var cv [8]uint32
	copy(cv[:], full[:8])
	return cv
}

func parentOutput(left, right *[8]uint32, flags uint32) output {
	var block [16]uint32
	copy(block[:8], left[:])
	copy(block[8:], right[:])
	return output{cv: iv, block: block, bl: blockLen, flags: flags | flagParent}
}

// chunkState — обработка одного чанка (≤ 1024 байт).
type chunkState struct {
	cv       [8]uint32
	counter  uint64
	block    [64]byte
	blockLen int
	blocks   int
}

func (c *chunkState) len() int { return c.blocks*blockLen + c.blockLen }

func (c *chunkState) startFlag() uint32 {
	if c.blocks == 0 {
		return flagChunkStart
	}
	return 0
}

func (c *chunkState) update(input []byte) {
	for len(input) > 0 {
		if c.blockLen == blockLen {
			block := bytesToWords(c.block[:])
			full := compress(&c.cv, &block, c.counter, blockLen, c.startFlag())
			copy(c.cv[:], full[:8])
			c.blocks++
			c.block = [64]byte{}
			c.blockLen = 0
		}
		n := copy(c.block[c.blockLen:], input)
		c.blockLen += n
		input = input[n:]
	}
}

// output — последний блок чанка остаётся в c.block до CHUNK_END-сжатия.
func (c *chunkState) output() output {
	return output{
		cv:      c.cv,
		block:   bytesToWords(c.block[:]),
		counter: c.counter,
		bl:      uint32(c.blockLen),
		flags:   c.startFlag() | flagChunkEnd,
	}
}

// Hasher — инкрементальный хэшер.
type Hasher struct {
	chunk      chunkState
	chunkCount uint64 // число завершённых чанков
	stack      [][8]uint32
}

// New — хэшер обычного хэша.
func New() *Hasher { return &Hasher{chunk: chunkState{cv: iv}} }

func (h *Hasher) addChunkCV(cv [8]uint32, totalChunks uint64) {
	for totalChunks&1 == 0 {
		left := h.stack[len(h.stack)-1]
		h.stack = h.stack[:len(h.stack)-1]
		out := parentOutput(&left, &cv, 0)
		cv = out.chainingValue()
		totalChunks >>= 1
	}
	h.stack = append(h.stack, cv)
}

// Update добавляет данные.
func (h *Hasher) Update(input []byte) {
	for len(input) > 0 {
		if h.chunk.len() == chunkLen {
			out := h.chunk.output()
			cv := out.chainingValue()
			h.chunkCount++
			h.addChunkCV(cv, h.chunkCount)
			h.chunk = chunkState{cv: iv, counter: h.chunkCount}
		}
		want := chunkLen - h.chunk.len()
		if want > len(input) {
			want = len(input)
		}
		h.chunk.update(input[:want])
		input = input[want:]
	}
}

// Sum финализирует (копию состояния) и отдаёт 32 байта.
func (h *Hasher) Sum() [32]byte {
	out := *h
	// текущий (не сброшенный) чанк — правый лист; stack — левые поддеревья сверху вниз
	last := out.chunk.output()
	for i := len(out.stack) - 1; i >= 0; i-- {
		cv := last.chainingValue()
		last = parentOutput(&out.stack[i], &cv, 0)
	}
	words := compress(&last.cv, &last.block, 0, last.bl, last.flags|flagRoot)
	var res [32]byte
	for i := 0; i < 8; i++ {
		res[i*4] = byte(words[i])
		res[i*4+1] = byte(words[i] >> 8)
		res[i*4+2] = byte(words[i] >> 16)
		res[i*4+3] = byte(words[i] >> 24)
	}
	return res
}

// Sum256 — хэш буфера.
func Sum256(b []byte) [32]byte {
	h := New()
	h.Update(b)
	return h.Sum()
}

// Hex — hex-строка хэша.
func Hex(b []byte) string {
	sum := Sum256(b)
	const digits = "0123456789abcdef"
	out := make([]byte, 64)
	for i, v := range sum {
		out[i*2] = digits[v>>4]
		out[i*2+1] = digits[v&0x0f]
	}
	return string(out)
}
