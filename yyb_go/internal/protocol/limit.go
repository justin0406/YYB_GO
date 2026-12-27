package protocol

import (
	"fmt"
	"io"
)

// readAllLimited reads r up to max bytes. Exceeding the limit is an error
// instead of an unbounded allocation: responses come from upstream hosts or
// a user-configured proxy and must not be able to exhaust memory.
func readAllLimited(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("response exceeds %d bytes", max)
	}
	return b, nil
}
