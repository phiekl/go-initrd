// SPDX-FileCopyrightText: 2026 Maxim Levchenko (WoozyMasta)
// SPDX-FileCopyrightText: 2026 Philip Eklöf
//
// SPDX-License-Identifier: MIT

// The LZO1X-1 compressor and the LZO1X decompressor in this file are derived
// from github.com/woozymasta/lzo v0.3.2 (compress_1x_fast.go, decompress.go
// and format_constants.go), under the MIT license (see LICENSES/MIT.txt at
// the repository root). They were trimmed to what Linux initrds need, and use
// encoding/binary instead of unsafe.

package lzo

import (
	"encoding/binary"
	"errors"
	"math"
	"math/bits"
)

// LZO1X format constants: match offset and length bounds, and the instruction
// byte markers of the match types.
const (
	maxOffsetM2 = 0x0800
	maxOffsetM3 = 0x4000
	maxOffsetM4 = 0xbfff

	maxLenM2 = 8
	maxLenM4 = 9

	markerM2 = 64
	markerM3 = 32
	markerM4 = 16
)

var (
	errInputOverrun       = errors.New("lzo: input overrun")
	errOutputOverrun      = errors.New("lzo: output overrun")
	errLookBehindUnderrun = errors.New("lzo: lookbehind underrun")
)

// maxCompressedSize returns the worst-case size of the LZO1X data of n bytes.
func maxCompressedSize(n int) int {
	return n + n/16 + 67
}

// compress1x returns src compressed with LZO1X-1.
func compress1x(src []byte) []byte {
	out := make([]byte, 0, maxCompressedSize(len(src)))
	var literalTailSize int
	if len(src) <= maxLenM2+5 {
		literalTailSize = len(src)
	} else {
		out, literalTailSize = compress1xCore(out, src)
	}
	if literalTailSize > 0 {
		out = appendLiteral(out, src[len(src)-literalTailSize:])
	}
	// The end of the stream: an M4 match with distance 0.
	return append(out, markerM4|1, 0, 0)
}

// Dictionary hash parameters of the compressor.
const (
	dictBits = 14
	dictMask = (1 << dictBits) - 1
	dictHigh = (dictMask >> 1) + 1
)

// compress1xCore performs the LZO1X-1 parse, and returns the output and the
// size of the pending literal tail.
func compress1xCore(out, in []byte) ([]byte, int) {
	inputLimit := len(in) - maxLenM2 - 5
	dict := make([]int32, 1<<dictBits)
	literalStart := 0
	inputPos := 4

	for {
		// Hash the next 4-byte sequence into the dictionary.
		key := int(in[inputPos+3])
		key = (key << 6) ^ int(in[inputPos+2])
		key = (key << 5) ^ int(in[inputPos+1])
		key = (key << 5) ^ int(in[inputPos+0])
		dictIndex := ((0x21 * key) >> 5) & dictMask

		matched := false

		// Probe two related hash slots.
		for attempt := range 2 {
			matchPos, matchOffset := findCandidate(dict, in, inputPos, dictIndex)
			tryMatch := matchPos >= 0 && (matchOffset <= maxOffsetM2 || in[matchPos+3] == in[inputPos+3])

			if tryMatch &&
				in[matchPos] == in[inputPos] &&
				in[matchPos+1] == in[inputPos+1] &&
				in[matchPos+2] == in[inputPos+2] {
				dict[dictIndex] = int32(inputPos + 1)

				if inputPos != literalStart {
					out = appendLiteral(out, in[literalStart:inputPos])
					literalStart = inputPos
				}

				var i int
				inputPos += 3

				// Short extension of the first bytes.
				for i = 3; i < 9; i++ {
					inputPos++
					if in[matchPos+i] != in[inputPos-1] {
						break
					}
				}

				if i < 9 {
					inputPos--
					matchLen := inputPos - literalStart

					// The shortest instruction that can represent the match.
					switch {
					case matchOffset <= maxOffsetM2:
						matchOffset--
						out = append(out,
							byte(((matchLen-1)<<5)|((matchOffset&7)<<2)),
							byte(matchOffset>>3),
						)
					case matchOffset <= maxOffsetM3:
						matchOffset--
						out = append(out,
							byte(markerM3|(matchLen-2)),
							byte((matchOffset&63)<<2),
							byte(matchOffset>>6),
						)
					default:
						matchOffset -= 0x4000
						out = append(out,
							byte(markerM4|((matchOffset&0x4000)>>11)|(matchLen-2)),
							byte((matchOffset&63)<<2),
							byte(matchOffset>>6),
						)
					}
				} else {
					// Long matches.
					inputPos += matchLength(in, matchPos+maxLenM2+1, inputPos)

					matchLen := inputPos - literalStart
					if matchOffset <= maxOffsetM3 {
						matchOffset--
						if matchLen <= 33 {
							out = append(out, byte(markerM3|(matchLen-2)))
						} else {
							out = append(out, byte(markerM3))
							out = appendMultiple(out, matchLen-33)
						}
					} else {
						matchOffset -= 0x4000
						if matchLen <= maxLenM4 {
							out = append(out, byte(markerM4|((matchOffset&0x4000)>>11)|(matchLen-2)))
						} else {
							out = append(out, byte(markerM4|((matchOffset&0x4000)>>11)))
							out = appendMultiple(out, matchLen-maxLenM4)
						}
					}
					out = append(out, byte((matchOffset&63)<<2), byte(matchOffset>>6))
				}

				literalStart = inputPos
				matched = true
				break
			}

			if attempt == 0 {
				dictIndex = (dictIndex & (dictMask & 0x7ff)) ^ (dictHigh | 0x1f)
			}
		}

		if !matched {
			// A literal, skipping ahead faster the longer the literal run.
			dict[dictIndex] = int32(inputPos + 1)
			inputPos += 1 + (inputPos-literalStart)>>5
		}
		if inputPos >= inputLimit {
			break
		}
	}

	return out, len(in) - literalStart
}

// matchLength returns the number of equal bytes starting at left and right,
// with 0 <= left < right < len(in).
func matchLength(in []byte, left, right int) int {
	start := right
	for right+8 <= len(in) {
		if diff := binary.LittleEndian.Uint64(in[left:]) ^ binary.LittleEndian.Uint64(in[right:]); diff != 0 {
			return right - start + bits.TrailingZeros64(diff)>>3
		}
		left += 8
		right += 8
	}
	for right < len(in) && in[left] == in[right] {
		left++
		right++
	}
	return right - start
}

// findCandidate returns the position and offset of the match candidate in the
// given dictionary slot, or -1 if there's none.
func findCandidate(dict []int32, in []byte, inputPos, dictIndex int) (matchPos int, matchOffset int) {
	matchPos = int(dict[dictIndex]) - 1
	if matchPos < 0 || inputPos == matchPos || inputPos-matchPos > maxOffsetM4 {
		return -1, 0
	}
	matchOffset = inputPos - matchPos
	if matchOffset <= maxOffsetM2 || in[matchPos+3] == in[inputPos+3] {
		return matchPos, matchOffset
	}
	return -1, 0
}

// appendLiteral appends a (non-empty) literal run and its instruction.
func appendLiteral(out []byte, lit []byte) []byte {
	switch n := len(lit); {
	case len(out) == 0 && n <= 238:
		out = append(out, byte(17+n))
	case n <= 3:
		// In the state bits of the previous instruction.
		out[len(out)-2] |= byte(n)
	case n <= 18:
		out = append(out, byte(n-3))
	default:
		out = append(out, 0)
		out = appendMultiple(out, n-18)
	}
	return append(out, lit...)
}

// appendMultiple appends the length t as zero bytes (for 255 each) and the
// remainder.
func appendMultiple(out []byte, t int) []byte {
	for t > 255 {
		out = append(out, 0)
		t -= 255
	}
	return append(out, byte(t))
}

// maxZeroExtendedChunks limits zero-extension runs, so that malformed data
// can't overflow the lengths.
const maxZeroExtendedChunks = math.MaxInt/255 - 2

// decompress1x decompresses the LZO1X data src into dst, and returns the
// number of bytes written and read (up to the end of the stream).
func decompress1x(dst, src []byte) (outWritten, inConsumed int, err error) {
	if len(src) == 0 {
		return 0, 0, errInputOverrun
	}

	var inst byte
	var state, nextState, matchLen, matchDist, inPos, outPos int

	inst, err = readByte(src, &inPos)
	if err != nil {
		return 0, 0, err
	}

	// The first byte can be an initial literal run, or else is the first
	// instruction of the main loop.
	switch {
	case inst >= 22:
		if err := copyLiteralRun(src, &inPos, dst, &outPos, int(inst)-17); err != nil {
			return 0, 0, err
		}
		state = 4
	case inst >= 18:
		nextState = int(inst - 17)
		if err := copyLiteralRun(src, &inPos, dst, &outPos, nextState); err != nil {
			return 0, 0, err
		}
		state = nextState
	}

	for {
		// The instruction is already loaded in the first iteration.
		if inPos > 1 || state > 0 {
			if inst, err = readByte(src, &inPos); err != nil {
				return 0, 0, err
			}
		}

		switch {
		case inst >= markerM2:
			b, err := readByte(src, &inPos)
			if err != nil {
				return 0, 0, err
			}
			matchDist = (int(b) << 3) + ((int(inst) >> 2) & 0x7) + 1
			matchLen = (int(inst) >> 5) + 1
			nextState = int(inst & 0x03)

		case inst >= markerM3:
			matchLen = int(inst&0x1f) + 2
			if matchLen == 2 {
				ext, err := readZeroExtension(src, &inPos)
				if err != nil {
					return 0, 0, err
				}
				tail, err := readByte(src, &inPos)
				if err != nil {
					return 0, 0, err
				}
				matchLen += ext*255 + 31 + int(tail)
			}
			v16, err := readLE16(src, &inPos)
			if err != nil {
				return 0, 0, err
			}
			matchDist = (int(v16) >> 2) + 1
			nextState = int(v16 & 0x03)

		case inst >= markerM4:
			matchLen = int(inst&0x7) + 2
			if matchLen == 2 {
				ext, err := readZeroExtension(src, &inPos)
				if err != nil {
					return 0, 0, err
				}
				tail, err := readByte(src, &inPos)
				if err != nil {
					return 0, 0, err
				}
				matchLen += ext*255 + 7 + int(tail)
			}
			v16, err := readLE16(src, &inPos)
			if err != nil {
				return 0, 0, err
			}
			baseDist := ((int(inst) & 0x8) << 11) + (int(v16) >> 2)
			if baseDist == 0 {
				// The end of the stream is an M4 match with distance 0 and
				// length 3.
				if matchLen != 3 {
					return 0, 0, errInputOverrun
				}
				return outPos, inPos, nil
			}
			matchDist = baseDist + 0x4000
			nextState = int(v16 & 0x03)

		default:
			if state == 0 {
				// A literal run.
				runLen := int(inst) + 3
				if runLen == 3 {
					ext, err := readZeroExtension(src, &inPos)
					if err != nil {
						return 0, 0, err
					}
					tail, err := readByte(src, &inPos)
					if err != nil {
						return 0, 0, err
					}
					runLen += ext*255 + 15 + int(tail)
				}
				if err := copyLiteralRun(src, &inPos, dst, &outPos, runLen); err != nil {
					return 0, 0, err
				}
				if inPos >= len(src) {
					return 0, 0, errInputOverrun
				}
				state = 4
				continue
			}

			// A short match.
			tail, err := readByte(src, &inPos)
			if err != nil {
				return 0, 0, err
			}
			nextState = int(inst & 0x03)
			if state != 4 {
				matchDist = (int(inst) >> 2) + (int(tail) << 2) + 1
				matchLen = 2
			} else {
				// After a literal run of 4 or more.
				matchDist = maxOffsetM2 + 1 + (int(inst) >> 2) + (int(tail) << 2)
				matchLen = 3
			}
		}

		matchPos := outPos - matchDist
		if matchPos < 0 {
			return 0, 0, errLookBehindUnderrun
		}
		if outPos+matchLen > len(dst) {
			return 0, 0, errOutputOverrun
		}
		copyMatch(dst, outPos, matchPos, matchDist, matchLen)
		outPos += matchLen
		if nextState > 0 {
			if err := copyLiteralRun(src, &inPos, dst, &outPos, nextState); err != nil {
				return 0, 0, err
			}
		}
		state = nextState
	}
}

func readByte(src []byte, inPos *int) (byte, error) {
	if *inPos >= len(src) {
		return 0, errInputOverrun
	}
	b := src[*inPos]
	*inPos++
	return b, nil
}

func readLE16(src []byte, inPos *int) (uint16, error) {
	if *inPos+2 > len(src) {
		return 0, errInputOverrun
	}
	v := binary.LittleEndian.Uint16(src[*inPos:])
	*inPos += 2
	return v, nil
}

// readZeroExtension consumes consecutive zero bytes, and returns their count.
func readZeroExtension(src []byte, inPos *int) (int, error) {
	start := *inPos
	i := start
	for i+8 <= len(src) && binary.LittleEndian.Uint64(src[i:]) == 0 {
		i += 8
	}
	for i < len(src) && src[i] == 0 {
		i++
	}
	*inPos = i
	if i-start > maxZeroExtendedChunks {
		return 0, errInputOverrun
	}
	return i - start, nil
}

// copyMatch copies a match of the given length at the given distance, which
// may overlap the bytes it writes.
func copyMatch(dst []byte, outPos, matchPos, dist, length int) {
	if dist >= length {
		copy(dst[outPos:outPos+length], dst[matchPos:matchPos+length])
		return
	}
	copy(dst[outPos:outPos+dist], dst[matchPos:outPos])
	for copied := dist; copied < length; {
		copied += copy(dst[outPos+copied:outPos+length], dst[outPos:outPos+copied])
	}
}

func copyLiteralRun(src []byte, inPos *int, dst []byte, outPos *int, n int) error {
	if *inPos+n > len(src) {
		return errInputOverrun
	}
	if *outPos+n > len(dst) {
		return errOutputOverrun
	}
	copy(dst[*outPos:], src[*inPos:*inPos+n])
	*inPos += n
	*outPos += n
	return nil
}
