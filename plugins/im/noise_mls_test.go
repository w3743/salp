package im

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestNoiseXXAndIKHandshakesAndTransport(t *testing.T) {
	for _, pattern := range []NoisePattern{NoisePatternXX, NoisePatternIK} {
		t.Run(string(pattern), func(t *testing.T) {
			aliceS, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			bobS, err := ecdh.X25519().GenerateKey(rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			prologue := []byte("salp-admission-cert-binding-v1")

			var remoteForAlice *ecdh.PublicKey
			if pattern == NoisePatternIK {
				remoteForAlice = bobS.PublicKey()
			}
			aliceHS, err := NewNoiseHandshake(pattern, true, aliceS, remoteForAlice, prologue)
			if err != nil {
				t.Fatal(err)
			}
			bobHS, err := NewNoiseHandshake(pattern, false, bobS, nil, prologue)
			if err != nil {
				t.Fatal(err)
			}

			msg1, _, done, err := aliceHS.WriteMessage([]byte("hello-1"))
			if err != nil || done {
				t.Fatalf("write msg1: done=%v err=%v", done, err)
			}
			p1, _, done, err := bobHS.ReadMessage(msg1)
			if err != nil || done || string(p1) != "hello-1" {
				t.Fatalf("read msg1: p=%q done=%v err=%v", p1, done, err)
			}

			msg2, bobSess, done2, err := bobHS.WriteMessage([]byte("hello-2"))
			if err != nil {
				t.Fatalf("write msg2: %v", err)
			}
			p2, aliceSess, doneA2, err := aliceHS.ReadMessage(msg2)
			if err != nil || string(p2) != "hello-2" {
				t.Fatalf("read msg2: p=%q err=%v", p2, err)
			}
			if pattern == NoisePatternXX {
				if done2 || doneA2 {
					t.Fatal("XX must not complete in 2 messages")
				}
				var msg3 []byte
				var doneA3 bool
				msg3, aliceSess, doneA3, err = aliceHS.WriteMessage([]byte("hello-3"))
				if err != nil || !doneA3 {
					t.Fatalf("write msg3: done=%v err=%v", doneA3, err)
				}
				var p3 []byte
				var doneB3 bool
				p3, bobSess, doneB3, err = bobHS.ReadMessage(msg3)
				if err != nil || !doneB3 || string(p3) != "hello-3" {
					t.Fatalf("read msg3: p=%q done=%v err=%v", p3, doneB3, err)
				}
			} else if !done2 || !doneA2 {
				t.Fatal("IK must complete in 2 messages")
			}

			if aliceSess.HandshakeHash != bobSess.HandshakeHash {
				t.Fatal("handshake hash mismatch")
			}
			if !bytes.Equal(aliceSess.RemoteStatic, bobS.PublicKey().Bytes()) {
				t.Fatal("alice remote static mismatch")
			}
			if !bytes.Equal(bobSess.RemoteStatic, aliceS.PublicKey().Bytes()) {
				t.Fatal("bob remote static mismatch")
			}
			ct, err := aliceSess.Seal([]byte("secret-dm"))
			if err != nil {
				t.Fatal(err)
			}
			pt, err := bobSess.Open(ct)
			if err != nil || string(pt) != "secret-dm" {
				t.Fatalf("bob open: %q %v", pt, err)
			}
			ct2, err := bobSess.Seal([]byte("reply-dm"))
			if err != nil {
				t.Fatal(err)
			}
			pt2, err := aliceSess.Open(ct2)
			if err != nil || string(pt2) != "reply-dm" {
				t.Fatalf("alice open: %q %v", pt2, err)
			}
			aliceSess.Zero()
			bobSess.Zero()
		})
	}
}

func TestNoisePrologueMismatchRejected(t *testing.T) {
	aliceS, _ := ecdh.X25519().GenerateKey(rand.Reader)
	bobS, _ := ecdh.X25519().GenerateKey(rand.Reader)
	aliceHS, _ := NewNoiseHandshake(NoisePatternIK, true, aliceS, bobS.PublicKey(), []byte("cert-A"))
	bobHS, _ := NewNoiseHandshake(NoisePatternIK, false, bobS, nil, []byte("cert-B"))
	msg1, _, _, err := aliceHS.WriteMessage([]byte("hi"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := bobHS.ReadMessage(msg1); err == nil {
		t.Fatal("mismatched prologue must fail handshake decryption")
	}
}

func TestMLSGroupAddRemoveAndRollbackRejection(t *testing.T) {
	aliceEdPub, aliceEdPriv, _ := ed25519.GenerateKey(rand.Reader)
	bobEdPub, _, _ := ed25519.GenerateKey(rand.Reader)
	aliceECDH, _ := ecdh.X25519().GenerateKey(rand.Reader)
	bobECDH, _ := ecdh.X25519().GenerateKey(rand.Reader)

	aliceGrp, err := NewMLSGroup("grp-mls-1", "alice", aliceECDH, aliceEdPub)
	if err != nil {
		t.Fatal(err)
	}
	commit1, welcome1, err := aliceGrp.AddMember("bob", bobECDH.PublicKey().Bytes(), bobEdPub, aliceEdPriv)
	if err != nil {
		t.Fatalf("add bob: %v", err)
	}
	if aliceGrp.Epoch != 1 {
		t.Fatalf("epoch = %d want 1", aliceGrp.Epoch)
	}
	bobGrp, err := JoinFromWelcome("bob", bobECDH, bobEdPub, commit1, welcome1)
	if err != nil {
		t.Fatalf("bob join welcome: %v", err)
	}
	epoch, ct, err := aliceGrp.SealApplication("alice", []byte("mls-hello"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := bobGrp.OpenApplication(epoch, "alice", ct)
	if err != nil || string(pt) != "mls-hello" {
		t.Fatalf("bob open app: %q %v", pt, err)
	}

	// Remove bob -> epoch advances to 2 and bob cannot decrypt epoch 2 messages.
	commit2, err := aliceGrp.RemoveMember("bob", aliceEdPriv)
	if err != nil {
		t.Fatalf("remove bob: %v", err)
	}
	if commit2.Epoch != 2 {
		t.Fatalf("commit2 epoch = %d", commit2.Epoch)
	}
	ep2, ct2, err := aliceGrp.SealApplication("alice", []byte("post-removal"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := bobGrp.OpenApplication(ep2, "alice", ct2); err == nil {
		t.Fatal("removed member must not decrypt epoch 2 ciphertext")
	}

	// Rollback commit (epoch <= current) must be rejected.
	if err := aliceGrp.ValidateCommit(commit1); err == nil {
		t.Fatal("expected epoch rollback rejection")
	}
}

func TestNoiseMLSTestVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "specs", "vectors", "noise_mls_vectors.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vec struct {
		NoiseHKDF2 struct {
			CKHex   string `json:"ck_hex"`
			IKMHex  string `json:"ikm_hex"`
			Out1Hex string `json:"out1_hex"`
			Out2Hex string `json:"out2_hex"`
		} `json:"noise_hkdf2"`
		MLSEpochSchedule struct {
			Epoch                uint64 `json:"epoch"`
			PrevInitSecretHex    string `json:"prev_init_secret_hex"`
			CommitSecretHex      string `json:"commit_secret_hex"`
			GroupContextHex      string `json:"group_context_hex"`
			EpochSecretHex       string `json:"epoch_secret_hex"`
			ApplicationSecretHex string `json:"application_secret_hex"`
			ConfirmationKeyHex   string `json:"confirmation_key_hex"`
			NextInitSecretHex    string `json:"next_init_secret_hex"`
		} `json:"mls_epoch_schedule"`
	}
	if err := json.Unmarshal(raw, &vec); err != nil {
		t.Fatal(err)
	}
	ck, _ := hex.DecodeString(vec.NoiseHKDF2.CKHex)
	ikm, _ := hex.DecodeString(vec.NoiseHKDF2.IKMHex)
	out1, out2, err := noiseHKDF2(ck, ikm)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(out1) != vec.NoiseHKDF2.Out1Hex || hex.EncodeToString(out2) != vec.NoiseHKDF2.Out2Hex {
		t.Fatalf("noiseHKDF2 vector mismatch: got (%x, %x)", out1, out2)
	}

	prevInit, _ := hex.DecodeString(vec.MLSEpochSchedule.PrevInitSecretHex)
	commitSec, _ := hex.DecodeString(vec.MLSEpochSchedule.CommitSecretHex)
	grpCtx, _ := hex.DecodeString(vec.MLSEpochSchedule.GroupContextHex)
	sec, err := deriveMLSEpochSecrets(vec.MLSEpochSchedule.Epoch, prevInit, commitSec, grpCtx)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(sec.EpochSecret[:]) != vec.MLSEpochSchedule.EpochSecretHex {
		t.Fatalf("epoch_secret mismatch: %x", sec.EpochSecret)
	}
	if hex.EncodeToString(sec.ApplicationSecret[:]) != vec.MLSEpochSchedule.ApplicationSecretHex {
		t.Fatalf("application_secret mismatch: %x", sec.ApplicationSecret)
	}
	if hex.EncodeToString(sec.ConfirmationKey[:]) != vec.MLSEpochSchedule.ConfirmationKeyHex {
		t.Fatalf("confirmation_key mismatch: %x", sec.ConfirmationKey)
	}
	if hex.EncodeToString(sec.InitSecret[:]) != vec.MLSEpochSchedule.NextInitSecretHex {
		t.Fatalf("next_init_secret mismatch: %x", sec.InitSecret)
	}
}
