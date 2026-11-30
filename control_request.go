package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
)

const maxControlJSONBody = 64 << 10

// decodeControlJSON accepts exactly one bounded JSON object with only the
// fields declared by the endpoint request type.
func decodeControlJSON(w http.ResponseWriter, r *http.Request, destination any) error {
	if r.Body == nil {
		return errors.New("control request body is required")
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxControlJSONBody))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		return err
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		if err == nil {
			return errors.New("control request must contain one JSON object")
		}
		return fmt.Errorf("control request must contain one JSON object: %w", err)
	}
	return nil
}
