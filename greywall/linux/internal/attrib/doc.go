//go:build linux

package attrib

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target bpfel -tags linux -type key4 -type key6 -type val attrib bpf/attrib.bpf.c -- -I/usr/include -I/usr/include/aarch64-linux-gnu -I/usr/include/x86_64-linux-gnu
