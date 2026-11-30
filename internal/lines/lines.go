// Package lines reads newline-separated records without letting one bad
// record end the read. bufio.Scanner stops at the first line longer than its
// buffer, which silently drops everything after a corrupt or hostile line.
package lines

import (
	"bufio"
	"bytes"
	"errors"
	"io"
)

// Max is the longest line handed to the callback; longer ones are skipped.
const Max = 1 << 20

// Each calls fn for every line of r up to Max bytes (without the newline)
// and returns how many longer lines it skipped. The slice is only valid
// during the call.
func Each(r io.Reader, fn func([]byte)) (skipped int, err error) {
	br := bufio.NewReaderSize(r, 64<<10)
	var buf []byte
	long := false
	for {
		chunk, err := br.ReadSlice('\n')
		switch {
		case long:
		case len(buf)+len(chunk) > Max+1:
			long, buf = true, buf[:0]
		default:
			buf = append(buf, chunk...)
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if long {
			skipped++
		} else if len(buf) > 0 {
			fn(bytes.TrimSuffix(bytes.TrimSuffix(buf, []byte("\n")), []byte("\r")))
		}
		long, buf = false, buf[:0]
		if err == io.EOF {
			return skipped, nil
		}
		if err != nil {
			return skipped, err
		}
	}
}
