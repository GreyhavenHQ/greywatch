//go:build linux

package fsmon

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target bpfel -tags linux -type event procmon bpf/procmon.bpf.c -- -I/usr/include -I/usr/include/aarch64-linux-gnu -I/usr/include/x86_64-linux-gnu
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target amd64,arm64 -tags linux -type sens_event sensread bpf/sensread.bpf.c -- -I/usr/include -I/usr/include/aarch64-linux-gnu -I/usr/include/x86_64-linux-gnu
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target bpfel -tags linux -type local_event -type user -type decision -type proc -type config -type chain -type affix -type entry -type profile_key -type anchor_key -type anchor -type name_key -type decision_key localfs bpf/localfs.bpf.c -- -I/usr/include -I/usr/include/aarch64-linux-gnu -I/usr/include/x86_64-linux-gnu
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target bpfel -tags linux -output-suffix _test testdeny bpf/testdeny.bpf.c -- -I/usr/include -I/usr/include/aarch64-linux-gnu -I/usr/include/x86_64-linux-gnu
