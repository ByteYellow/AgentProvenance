package sensor

import (
	"bytes"
	"compress/gzip"
	"io"

	"github.com/cilium/ebpf"
)

func loadCompressedSensorBPF(data []byte) (*ebpf.CollectionSpec, error) {
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	object, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return ebpf.LoadCollectionSpecFromReader(bytes.NewReader(object))
}
