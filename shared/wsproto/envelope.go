package wsproto

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/lite-plus/lite-plus-next/shared/apierr"
)

// Frame is the unified multiplexed WSS message envelope shared by Panel and Agent.
type Frame struct {
	Type      string          `json:"type"`
	RequestID string          `json:"request_id,omitempty"`
	Seq       uint64          `json:"seq"`
	TS        int64           `json:"ts"`
	Payload   json.RawMessage `json:"payload,omitempty"`
	Error     *apierr.Error   `json:"error,omitempty"`
}

// NewFrame encodes payload into a Frame with current UTC unix timestamp.
func NewFrame(frameType, requestID string, seq uint64, payload any) (Frame, error) {
	var raw json.RawMessage
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return Frame{}, fmt.Errorf("marshal frame payload: %w", err)
		}
		raw = b
	}
	return Frame{
		Type:      frameType,
		RequestID: requestID,
		Seq:       seq,
		TS:        time.Now().UTC().Unix(),
		Payload:   raw,
	}, nil
}

// NewReply builds a success reply frame correlated to requestID.
func NewReply(frameType, requestID string, seq uint64, payload any) (Frame, error) {
	return NewFrame(frameType, requestID, seq, payload)
}

// NewErrorReply builds an error reply frame correlated to requestID.
func NewErrorReply(frameType, requestID string, seq uint64, apiErr *apierr.Error) Frame {
	if apiErr == nil {
		apiErr = apierr.Internal("unknown rpc error")
	}
	return Frame{
		Type:      frameType,
		RequestID: requestID,
		Seq:       seq,
		TS:        time.Now().UTC().Unix(),
		Error:     apiErr,
	}
}

// DecodePayload unmarshals Frame.Payload into dst.
func (f Frame) DecodePayload(dst any) error {
	if len(f.Payload) == 0 {
		return nil
	}
	return json.Unmarshal(f.Payload, dst)
}

// MarshalFrame serializes a Frame to JSON bytes.
func MarshalFrame(f Frame) ([]byte, error) {
	return json.Marshal(f)
}

// UnmarshalFrame deserializes JSON bytes into a Frame and validates required Type.
func UnmarshalFrame(data []byte) (Frame, error) {
	var f Frame
	if err := json.Unmarshal(data, &f); err != nil {
		return Frame{}, fmt.Errorf("unmarshal frame: %w", err)
	}
	if f.Type == "" {
		return Frame{}, fmt.Errorf("frame missing type")
	}
	return f, nil
}
