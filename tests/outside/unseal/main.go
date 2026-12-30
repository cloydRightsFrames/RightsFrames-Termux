// Command unseal opens what a RightsFrames node seals with its passphrase, using Go's own
// cryptography and nothing of this repository: a signing key, or a whole backup.
//
//	unseal key signing_key.pem > key.der              PKCS#8, as OpenSSL reads it
//	unseal backup rf-backup-20261230T083000Z-a00000043.rfb FOLDER
//
// The passphrase is the first line of its input. FOLDER must not exist yet; after exit code 0 it
// holds exactly the files that the backup lists, and after any other nothing in it counts.
//
// It was written from the descriptions at the top of core/rf_keyseal.py and core/rf_backup.py.
// The tests open with it what the node has sealed (tests/test_outside_unseal.py), and whoever has
// a backup and its passphrase gets the data back with it if nothing of RightsFrames runs any more:
//
//	cd tests/outside && go run ./unseal backup FILE FOLDER < passphrase.txt
package main

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/aes"
	"crypto/cipher"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/scrypt"
)

// header is what stands in the clear in front of everything that is sealed, and is
// authenticated together with it.
type header struct {
	Schema string `json:"schema"`
	Role   string `json:"role"`  // of a key
	Chunk  int    `json:"chunk"` // of a backup: the size of its pieces
	AEAD   string `json:"aead"`
	Nonce  []byte `json:"nonce"`
	KDF    struct {
		Name       string `json:"name"`
		Salt       []byte `json:"salt"`
		MemoryCost uint32 `json:"memory_cost"` // Argon2id, in KiB
		Iterations uint32 `json:"iterations"`
		Lanes      uint8  `json:"lanes"`
		N          int    `json:"n"` // scrypt
		R          int    `json:"r"`
		P          int    `json:"p"`
	} `json:"kdf"`
}

// open derives the key that the header describes from the passphrase.
func (h header) open(passphrase []byte) (cipher.AEAD, error) {
	if h.AEAD != "AES-256-GCM" {
		return nil, fmt.Errorf("unknown cipher %q", h.AEAD)
	}
	var key []byte
	var err error
	switch h.KDF.Name {
	case "argon2id":
		key = argon2.IDKey(passphrase, h.KDF.Salt, h.KDF.Iterations, h.KDF.MemoryCost, h.KDF.Lanes, 32)
	case "scrypt":
		key, err = scrypt.Key(passphrase, h.KDF.Salt, h.KDF.N, h.KDF.R, h.KDF.P, 32)
	default:
		err = fmt.Errorf("unknown key derivation %q", h.KDF.Name)
	}
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// unsealKey returns the private key in a sealed file (rf.sealed-key.v1), as PKCS#8.
func unsealKey(name string, passphrase []byte) ([]byte, error) {
	data, err := os.ReadFile(name)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "RF SEALED PRIVATE KEY" {
		return nil, errors.New("not a sealed key")
	}
	var document struct {
		Header     json.RawMessage `json:"header"`
		Ciphertext []byte          `json:"ciphertext"`
	}
	var h header
	if err = json.Unmarshal(block.Bytes, &document); err == nil {
		err = json.Unmarshal(document.Header, &h)
	}
	if err != nil {
		return nil, err
	}
	if h.Schema != "rf.sealed-key.v1" {
		return nil, fmt.Errorf("unknown format %q", h.Schema)
	}
	aead, err := h.open(passphrase)
	if err != nil {
		return nil, err
	}
	if len(h.Nonce) != aead.NonceSize() {
		return nil, errors.New("the nonce has the wrong length")
	}
	return aead.Open(nil, h.Nonce, document.Ciphertext, document.Header)
}

// chunks reads the content of a backup piece by piece (STREAM): each has its number in its nonce,
// and the last one a mark that it is the last.
type chunks struct {
	in     *bufio.Reader
	aead   cipher.AEAD
	header []byte
	nonce  []byte
	size   int
	number uint32
	ready  []byte
	done   bool
}

func (c *chunks) Read(p []byte) (int, error) {
	for len(c.ready) == 0 {
		if c.done {
			return 0, io.EOF
		}
		sealed := make([]byte, c.size+c.aead.Overhead())
		n, err := io.ReadFull(c.in, sealed)
		if err != nil && err != io.ErrUnexpectedEOF {
			return 0, errors.New("the end is missing")
		}
		_, err = c.in.Peek(1)
		c.done = err != nil
		nonce := binary.BigEndian.AppendUint32(bytes.Clone(c.nonce), c.number)
		if c.done {
			nonce = append(nonce, 1)
		} else {
			nonce = append(nonce, 0)
		}
		if c.ready, err = c.aead.Open(nil, nonce, sealed[:n], c.header); err != nil {
			return 0, fmt.Errorf("piece %d: %w", c.number, err)
		}
		c.number++
	}
	n := copy(p, c.ready)
	c.ready = c.ready[n:]
	return n, nil
}

// content is what a backup holds, in either format, checked while it is read.
func content(in *bufio.Reader, passphrase []byte) (io.Reader, error) {
	line, err := in.ReadString('\n')
	if err != nil {
		return nil, errors.New("not a backup")
	}
	schema, encoded, _ := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	var h header
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, err
	}
	if h.Schema != schema {
		return nil, errors.New("the first line names two formats")
	}
	aead, err := h.open(passphrase)
	if err != nil {
		return nil, err
	}
	switch schema {
	case "rf.backup.v2":
		if len(h.Nonce) != 7 || h.Chunk < 1 || h.Chunk > 64<<20 {
			return nil, errors.New("the nonce or the size of the pieces is wrong")
		}
		return &chunks{in: in, aead: aead, header: raw, nonce: h.Nonce, size: h.Chunk}, nil
	case "rf.backup.v1": // up to release 0.8.0: all of it in one piece
		if len(h.Nonce) != aead.NonceSize() {
			return nil, errors.New("the nonce has the wrong length")
		}
		sealed, err := io.ReadAll(in)
		if err != nil {
			return nil, err
		}
		plain, err := aead.Open(nil, h.Nonce, sealed, raw)
		return bytes.NewReader(plain), err
	}
	return nil, fmt.Errorf("unknown format %q", schema)
}

// file is what the backup's list says of one: its size and its SHA-256.
type file struct {
	size int64
	hash string
}

func (f *file) UnmarshalJSON(data []byte) error {
	return json.Unmarshal(data, &[]any{&f.size, &f.hash})
}

// unsealBackup unpacks a backup into a new folder.
func unsealBackup(name, folder string, passphrase []byte) (int, error) {
	in, err := os.Open(name)
	if err != nil {
		return 0, err
	}
	defer in.Close()
	plain, err := content(bufio.NewReader(in), passphrase)
	if err != nil {
		return 0, err
	}
	unzipped, err := gzip.NewReader(plain)
	if err != nil {
		return 0, err
	}
	if err := os.Mkdir(folder, 0o700); err != nil {
		return 0, err
	}
	root, err := os.OpenRoot(folder) // nothing gets out of it, whatever the archive says
	if err != nil {
		return 0, err
	}
	defer root.Close()

	var list struct {
		Files map[string]file `json:"files"`
	}
	found := map[string]file{}
	archive := tar.NewReader(unzipped)
	for {
		entry, err := archive.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, err
		}
		if entry.Name == "MANIFEST.json" {
			if err := json.NewDecoder(archive).Decode(&list); err != nil {
				return 0, err
			}
			continue
		}
		if entry.Typeflag != tar.TypeReg {
			return 0, fmt.Errorf("%q is no file", entry.Name)
		}
		if err := root.MkdirAll(filepath.Dir(filepath.FromSlash(entry.Name)), 0o700); err != nil {
			return 0, err
		}
		out, err := root.OpenFile(filepath.FromSlash(entry.Name), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return 0, err
		}
		hash := sha256.New()
		size, err := io.Copy(io.MultiWriter(out, hash), archive)
		if err := errors.Join(err, out.Close()); err != nil {
			return 0, err
		}
		found[entry.Name] = file{size, hex.EncodeToString(hash.Sum(nil))}
	}
	if _, err := io.Copy(io.Discard, unzipped); err != nil { // to the end: only then nothing is missing
		return 0, err
	}
	if _, err := io.Copy(io.Discard, plain); err != nil {
		return 0, err
	}
	if len(found) == 0 || !maps.Equal(found, list.Files) {
		return 0, errors.New("it does not hold exactly the files that it lists")
	}
	return len(found), nil
}

func main() {
	err := errors.New("usage: unseal key FILE > key.der, or unseal backup FILE FOLDER; the passphrase is the first line of the input")
	if len(os.Args) >= 3 {
		var passphrase []byte
		passphrase, err = bufio.NewReader(os.Stdin).ReadBytes('\n')
		if err == io.EOF {
			err = nil
		}
		passphrase = bytes.TrimRight(passphrase, "\r\n")
		switch {
		case err != nil:
		case os.Args[1] == "key" && len(os.Args) == 3:
			var key []byte
			if key, err = unsealKey(os.Args[2], passphrase); err == nil {
				_, err = os.Stdout.Write(key)
			}
		case os.Args[1] == "backup" && len(os.Args) == 4:
			var files int
			if files, err = unsealBackup(os.Args[2], os.Args[3], passphrase); err == nil {
				fmt.Printf("%d files, each as the backup lists it\n", files)
			}
		default:
			err = fmt.Errorf("unknown command %q", os.Args[1])
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "unseal:", err)
		os.Exit(1)
	}
}
