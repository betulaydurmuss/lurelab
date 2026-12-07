package proxyproto

import (
	"bufio"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestRead(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("PROXY TCP4 203.0.113.7 127.0.0.1 41000 2323\r\nroot\r\n"))
	ap, err := Read(r)
	if err != nil || ap.Addr().String() != "203.0.113.7" || ap.Port() != 41000 {
		t.Fatalf("%v %v", ap, err)
	}
	rest, _ := io.ReadAll(r)
	if string(rest) != "root\r\n" {
		t.Fatalf("payload after the header: %q", rest)
	}
	ap, err = Read(bufio.NewReader(strings.NewReader("PROXY TCP6 2001:db8::7 ::1 5000 80\r\n")))
	if err != nil || ap.Addr().String() != "2001:db8::7" {
		t.Fatalf("v6: %v %v", ap, err)
	}
}

func TestNoHeaderKeepsBytes(t *testing.T) {
	r := bufio.NewReader(strings.NewReader("GET / HTTP/1.0\r\n"))
	if _, err := Read(r); !errors.Is(err, ErrNoHeader) {
		t.Fatal(err)
	}
	if line, _ := r.ReadString('\n'); line != "GET / HTTP/1.0\r\n" {
		t.Fatalf("bytes lost: %q", line)
	}
}

func TestMalformed(t *testing.T) {
	for _, in := range []string{
		"PROXY TCP4 x 127.0.0.1 1 2\r\n",
		"PROXY TCP4 2001:db8::1 ::1 1 2\r\n",
		"PROXY TCP4 1.2.3.4 5.6.7.8 99999 2\r\n",
		"PROXY TCP4 1.2.3.4\r\n",
		"PROXY " + strings.Repeat("A", 200) + "\n",
	} {
		if _, err := Read(bufio.NewReader(strings.NewReader(in))); err == nil || errors.Is(err, ErrNoHeader) {
			t.Errorf("%q: %v", in, err)
		}
	}
	if _, err := Read(bufio.NewReader(strings.NewReader("PROXY UNKNOWN\r\n"))); !errors.Is(err, ErrNoHeader) {
		t.Fatal("UNKNOWN means no address")
	}
}
