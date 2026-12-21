//go:build windows

package secret

import (
	"errors"
	"fmt"
	"runtime"
	"syscall"
	"unsafe"
)

// advapi32.dll is on the Windows KnownDLLs list, so the loader maps it from
// System32 whatever the search path holds: a planted copy next to the
// executable is never used.
var (
	advapi32   = syscall.NewLazyDLL("advapi32.dll")
	credWrite  = advapi32.NewProc("CredWriteW")
	credRead   = advapi32.NewProc("CredReadW")
	credDelete = advapi32.NewProc("CredDeleteW")
	credFree   = advapi32.NewProc("CredFree")
)

const (
	credTypeGeneric = 1
	// CRED_PERSIST_LOCAL_MACHINE: kept on this computer, not roamed with a
	// domain profile to every machine the user logs on to.
	credPersistLocalMachine = 2
)

// credential is CREDENTIALW. Field order and types give the same layout as
// the C struct on 386, amd64 and arm64.
type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        syscall.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

type credentialManager struct{}

func system() (Store, error) {
	if err := advapi32.Load(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	return credentialManager{}, nil
}

func (credentialManager) Name() string { return "Windows Credential Manager" }

// Entries show in Credential Manager under Windows Credentials as
// "keenetic-mcp:<account>".
func target(account string) (*uint16, error) {
	return syscall.UTF16PtrFromString(Service + ":" + account)
}

func (credentialManager) Set(account, secret string) error {
	if err := check(account, secret, true); err != nil {
		return err
	}
	name, err := target(account)
	if err != nil {
		return err
	}
	user, err := syscall.UTF16PtrFromString(account)
	if err != nil {
		return err
	}
	blob := []byte(secret)
	defer clear(blob)
	cred := credential{
		Type:               credTypeGeneric,
		TargetName:         name,
		UserName:           user,
		Persist:            credPersistLocalMachine,
		CredentialBlobSize: uint32(len(blob)), // #nosec G115 -- check caps the secret at maxSecret bytes
		CredentialBlob:     &blob[0],
	}
	ok, _, callErr := credWrite.Call(uintptr(unsafe.Pointer(&cred)), 0) // #nosec G103 -- CredWriteW takes the struct by address
	runtime.KeepAlive(blob)
	if ok == 0 {
		return fmt.Errorf("the Credential Manager refused to store the password: %w", callErr)
	}
	return nil
}

func (credentialManager) Get(account string) (string, error) {
	if err := check(account, "", false); err != nil {
		return "", err
	}
	name, err := target(account)
	if err != nil {
		return "", err
	}
	var cred *credential
	ok, _, callErr := credRead.Call(uintptr(unsafe.Pointer(name)), credTypeGeneric, 0, uintptr(unsafe.Pointer(&cred))) // #nosec G103 -- CredReadW takes the name and the result pointer by address
	if ok == 0 {
		if errors.Is(callErr, syscall.ERROR_NOT_FOUND) {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("could not read from Credential Manager: %w", callErr)
	}
	if cred == nil {
		return "", errors.New("the Credential Manager reported success but returned no credential")
	}
	defer free(cred)
	if cred.CredentialBlobSize == 0 || cred.CredentialBlob == nil {
		return "", ErrNotFound
	}
	blob := unsafe.Slice(cred.CredentialBlob, cred.CredentialBlobSize) // #nosec G103 -- the blob Windows allocated, CredentialBlobSize bytes long
	secret := string(blob)
	// The copy Windows allocated is freed above; wipe it first.
	clear(blob)
	return secret, nil
}

func (credentialManager) Delete(account string) error {
	if err := check(account, "", false); err != nil {
		return err
	}
	name, err := target(account)
	if err != nil {
		return err
	}
	ok, _, callErr := credDelete.Call(uintptr(unsafe.Pointer(name)), credTypeGeneric, 0) // #nosec G103 -- CredDeleteW takes the name by address
	if ok == 0 && !errors.Is(callErr, syscall.ERROR_NOT_FOUND) {
		return fmt.Errorf("could not delete from Credential Manager: %w", callErr)
	}
	return nil
}

// free hands back the credential CredReadW allocated.
func free(cred *credential) {
	//nolint:errcheck // CredFree returns nothing; Call's error is whatever GetLastError last held.
	credFree.Call(uintptr(unsafe.Pointer(cred))) // #nosec G103 -- CredFree takes the pointer CredReadW gave
}
