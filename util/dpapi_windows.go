//go:build windows

package util

import (
	"errors"
	"runtime"
	"syscall"
	"unsafe"
)

const cryptprotectUIForbidden = 0x1

var (
	crypt32                = syscall.NewLazyDLL("crypt32.dll")
	kernel32               = syscall.NewLazyDLL("kernel32.dll")
	procCryptProtectData   = crypt32.NewProc("CryptProtectData")
	procCryptUnprotectData = crypt32.NewProc("CryptUnprotectData")
	procLocalFree          = kernel32.NewProc("LocalFree")
	dpapiEntropy           = []byte("HDU-KillCourse-Key-v1")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func makeBlob(data []byte) *dataBlob {
	if len(data) == 0 {
		return &dataBlob{}
	}
	return &dataBlob{
		cbData: uint32(len(data)),
		pbData: &data[0],
	}
}

func callCryptProc(proc *syscall.LazyProc, input []byte, emptyErrMsg string) ([]byte, error) {
	if len(input) == 0 {
		return nil, errors.New(emptyErrMsg)
	}
	inBlob := makeBlob(input)
	entropyBlob := makeBlob(dpapiEntropy)
	var outBlob dataBlob

	r1, _, err := proc.Call(
		uintptr(unsafe.Pointer(inBlob)),
		0,
		uintptr(unsafe.Pointer(entropyBlob)),
		0,
		0,
		cryptprotectUIForbidden,
		uintptr(unsafe.Pointer(&outBlob)),
	)
	runtime.KeepAlive(input)
	runtime.KeepAlive(dpapiEntropy)
	runtime.KeepAlive(inBlob)
	runtime.KeepAlive(entropyBlob)
	if r1 == 0 {
		return nil, err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(outBlob.pbData)))

	out := make([]byte, outBlob.cbData)
	copy(out, unsafe.Slice(outBlob.pbData, outBlob.cbData))
	return out, nil
}

func protectSecretKey(plain []byte) ([]byte, error) {
	return callCryptProc(procCryptProtectData, plain, "empty secret key")
}

func unprotectSecretKey(cipher []byte) ([]byte, error) {
	return callCryptProc(procCryptUnprotectData, cipher, "empty protected key")
}
