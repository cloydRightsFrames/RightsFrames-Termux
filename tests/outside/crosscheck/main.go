// Command crosscheck checks what RightsFrames signs with other projects' libraries only.
//
// The node (core/) and the independent verifier (verifier/) are both this project's code.
// Here the COSE message is read by veraison/go-cose, the proof by fxamacker/cbor, the
// RFC 9162 path is computed by transparency-dev/merkle, and the signatures are checked by
// Go's own crypto/ed25519 and crypto/mldsa and by cloudflare/circl (SLH-DSA). The lines
// between them follow docs/EVIDENCE-BUNDLE-SPEC.md and use nothing of this repository.
//
// One JSON object per input line, one per output line:
//
//	{"op": "receipt", "receipt": …, "key": …, "leaf": …}        a COSE receipt of inclusion
//	{"op": "receipt", "receipt": …, "key": …, "old_root": …}    a COSE receipt of consistency
//	{"op": "signature", "algorithm": "ml-dsa-87", "context": "rf.anchor.v6",
//	 "message": …, "signature": …, "key": …}                    one signature of an anchor
//
// Bytes are base64, and a key is the raw public key. The answer is {"ok": true, …} with what
// the receipt says, or {"ok": false, "error": …}.
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/cloudflare/circl/sign/slhdsa"
	"github.com/fxamacker/cbor/v2"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"
	"github.com/veraison/go-cose"
)

// Labels of RFC 9942 (vds, vdp and its two kinds of proof), of the CWT claims, and the
// private label in which RightsFrames signs the size of the tree.
const (
	labelCWTClaims   = int64(15)
	labelVDS         = int64(395)
	labelVDP         = int64(396)
	labelTreeSize    = int64(-65537)
	vdsRFC9162SHA256 = int64(1)
	proofInclusion   = int64(-1)
	proofConsistency = int64(-2)
)

// The COSE algorithm identifiers of the three signatures that have one.
var coseAlgorithms = map[cose.Algorithm]string{-19: "ed25519", -49: "ml-dsa-65", -50: "ml-dsa-87"}

type request struct {
	Op        string `json:"op"`
	Receipt   []byte `json:"receipt"`
	Key       []byte `json:"key"`
	Leaf      []byte `json:"leaf"`
	OldRoot   []byte `json:"old_root"`
	Algorithm string `json:"algorithm"`
	Context   string `json:"context"`
	Message   []byte `json:"message"`
	Signature []byte `json:"signature"`
}

type answer struct {
	OK        bool   `json:"ok"`
	Error     string `json:"error,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`
	KeyID     string `json:"key_id,omitempty"`
	Issuer    string `json:"issuer,omitempty"`
	IssuedAt  int64  `json:"issued_at,omitempty"`
	Anchor    string `json:"anchor_hash,omitempty"`
	First     uint64 `json:"first"` // the leaf's index, or the size of the earlier tree
	Size      uint64 `json:"size"`
	Root      string `json:"root,omitempty"`
}

func checkSignature(algorithm, context string, key, message, signature []byte) error {
	switch algorithm {
	case "ed25519":
		if len(key) != ed25519.PublicKeySize {
			return errors.New("not an Ed25519 public key")
		}
		if context != "" {
			return errors.New("plain Ed25519 has no context")
		}
		if !ed25519.Verify(key, message, signature) {
			return errors.New("the Ed25519 signature does not verify")
		}
		return nil
	case "ml-dsa-65", "ml-dsa-87":
		parameters := mldsa.MLDSA65()
		if algorithm == "ml-dsa-87" {
			parameters = mldsa.MLDSA87()
		}
		public, err := mldsa.NewPublicKey(parameters, key)
		if err != nil {
			return err
		}
		return mldsa.Verify(public, message, signature, &mldsa.Options{Context: context})
	case "slh-dsa-sha2-256s":
		public := slhdsa.PublicKey{ID: slhdsa.SHA2_256s}
		if err := public.UnmarshalBinary(key); err != nil {
			return err
		}
		if !slhdsa.Verify(&public, slhdsa.NewMessage(message), signature, []byte(context)) {
			return errors.New("the SLH-DSA signature does not verify")
		}
		return nil
	}
	return fmt.Errorf("unknown algorithm %q", algorithm)
}

// verifier lets go-cose, which has none of the three algorithm identifiers yet, check
// them with checkSignature. COSE signs without a context.
type verifier struct {
	algorithm cose.Algorithm
	name      string
	key       []byte
}

func (v verifier) Algorithm() cose.Algorithm { return v.algorithm }

func (v verifier) Verify(content, signature []byte) error {
	return checkSignature(v.name, "", v.key, content, signature)
}

func checkReceipt(r request) (*answer, error) {
	var message cose.Sign1Message
	if err := message.UnmarshalCBOR(r.Receipt); err != nil {
		return nil, err
	}
	protected := message.Headers.Protected
	algorithm, err := protected.Algorithm()
	if err != nil {
		return nil, err
	}
	name, known := coseAlgorithms[algorithm]
	if !known {
		return nil, fmt.Errorf("unknown COSE algorithm %d", algorithm)
	}
	out := &answer{Algorithm: name}
	if kid, ok := protected[cose.HeaderLabelKeyID].([]byte); ok {
		out.KeyID = string(kid)
	}
	if claims, ok := protected[labelCWTClaims].(map[any]any); ok {
		out.Issuer, _ = claims[int64(1)].(string)
		out.IssuedAt, _ = claims[int64(6)].(int64)
		if id, ok := claims[int64(7)].([]byte); ok {
			out.Anchor = hex.EncodeToString(id)
		}
	}
	if vds, ok := protected[labelVDS].(int64); !ok || vds != vdsRFC9162SHA256 {
		return nil, errors.New("not an RFC9162_SHA256 receipt")
	}
	signedSize, ok := protected[labelTreeSize].(int64)
	if !ok {
		return nil, errors.New("the size of the tree is not signed")
	}

	kind := proofInclusion
	if r.Leaf == nil {
		kind = proofConsistency
	}
	proofs, _ := message.Headers.Unprotected[labelVDP].(map[any]any)
	list, _ := proofs[kind].([]any)
	if len(proofs) != 1 || len(list) != 1 {
		return nil, errors.New("not one proof of the kind asked for")
	}
	encoded, _ := list[0].([]byte)
	var path struct {
		_     struct{} `cbor:",toarray"`
		A, B  uint64
		Nodes [][]byte
	}
	if err := cbor.Unmarshal(encoded, &path); err != nil {
		return nil, err
	}

	var root []byte
	if kind == proofInclusion { // [tree size, leaf index, path]
		out.Size, out.First = path.A, path.B
		root, err = proof.RootFromInclusionProof(rfc6962.DefaultHasher, path.B, path.A,
			rfc6962.DefaultHasher.HashLeaf(r.Leaf), path.Nodes)
	} else { // [earlier size, later size, path]
		out.First, out.Size = path.A, path.B
		root, err = proof.RootFromConsistencyProof(rfc6962.DefaultHasher, path.A, path.B, path.Nodes, r.OldRoot)
	}
	if err != nil {
		return nil, err
	}
	if out.Size != uint64(signedSize) {
		return nil, errors.New("the proof is for another tree size than the signed one")
	}
	if message.Payload != nil {
		return nil, errors.New("the payload is not detached")
	}
	message.Payload = root
	if err := message.Verify(nil, verifier{algorithm, name, r.Key}); err != nil {
		return nil, err
	}
	out.OK, out.Root = true, hex.EncodeToString(root)
	return out, nil
}

func check(line []byte) *answer {
	var r request
	err := json.Unmarshal(line, &r)
	if err == nil {
		switch r.Op {
		case "receipt":
			var out *answer
			if out, err = checkReceipt(r); err == nil {
				return out
			}
		case "signature":
			if err = checkSignature(r.Algorithm, r.Context, r.Key, r.Message, r.Signature); err == nil {
				return &answer{OK: true, Algorithm: r.Algorithm}
			}
		default:
			err = fmt.Errorf("unknown op %q", r.Op)
		}
	}
	return &answer{Error: err.Error()}
}

func main() {
	lines := bufio.NewScanner(os.Stdin)
	lines.Buffer(nil, 1<<20)
	out := json.NewEncoder(os.Stdout)
	for lines.Scan() {
		if err := out.Encode(check(lines.Bytes())); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	if err := lines.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
