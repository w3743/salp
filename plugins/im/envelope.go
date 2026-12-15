package im

import (
	"errors"

	"github.com/w3743/salp/pkg/mailbox"
)

// BuildEnvelope creates an opaque blind envelope for offline IM/group delivery.
// Only the official IM and group protocol namespaces are accepted.
func BuildEnvelope(envelopeID, protocolID string, recipientPub, senderPub, ciphertext []byte, expireAt int64) (mailbox.BlindEnvelope, error) {
	if envelopeID == "" || len(recipientPub) == 0 || len(ciphertext) == 0 {
		return mailbox.BlindEnvelope{}, errors.New("im: envelope requires id, recipient and ciphertext")
	}
	if protocolID != ProtocolIM && protocolID != ProtocolGroup {
		return mailbox.BlindEnvelope{}, errors.New("im: unsupported envelope protocol")
	}
	return mailbox.BlindEnvelope{
		EnvelopeID:      envelopeID,
		ProtocolID:      protocolID,
		RecipientPubKey: append([]byte(nil), recipientPub...),
		SenderPubKey:    append([]byte(nil), senderPub...),
		Ciphertext:      append([]byte(nil), ciphertext...),
		ExpireAt:        expireAt,
	}, nil
}
