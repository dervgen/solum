package httpc

import (
	"bufio"
	"bytes"
	"testing"
)

func buildServerWSFrame(fin bool, opcode byte, payload []byte) []byte {
	var b bytes.Buffer
	first := opcode & 0x0f
	if fin {
		first |= 0x80
	}
	b.WriteByte(first)
	b.WriteByte(byte(len(payload)))
	b.Write(payload)
	return b.Bytes()
}

func TestWSConn_ReadTextFragmentedAndRejectsInterleavedDataFrame(t *testing.T) {
	t.Parallel()

	// 1. Valid fragmented message (text fin=false + cont fin=true).
	var valid bytes.Buffer
	valid.Write(buildServerWSFrame(false, wsOpcodeText, []byte("hello ")))
	valid.Write(buildServerWSFrame(true, wsOpcodeCont, []byte("world")))
	ws1 := &WSConn{br: bufio.NewReader(&valid)}
	got, err := ws1.ReadText(0)
	if err != nil {
		t.Fatalf("ReadText valid fragmented: %v", err)
	}
	if got != "hello world" {
		t.Fatalf("got %q, want %q", got, "hello world")
	}

	// 2. Invalid interleaved text frame while inFrag==true must return a protocol error.
	var invalid bytes.Buffer
	invalid.Write(buildServerWSFrame(false, wsOpcodeText, []byte("part1")))
	invalid.Write(buildServerWSFrame(true, wsOpcodeText, []byte("illegal")))
	ws2 := &WSConn{br: bufio.NewReader(&invalid)}
	if _, err := ws2.ReadText(0); err == nil {
		t.Fatal("expected interleaved data frame during fragmented message to fail with protocol error")
	}
}
