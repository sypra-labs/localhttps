package main

import (
	"log"
	"net/http"
)

// respondError keeps internal causes out of browser and API responses. The
// daemon log retains the operation and original error for operators.
func respondError(w http.ResponseWriter, status int, operation string, err error) {
	logInternalError(operation, err)
	message := "request could not be completed"
	switch status {
	case http.StatusUnauthorized:
		message = "unauthorized"
	case http.StatusForbidden:
		message = "forbidden"
	case http.StatusNotFound:
		message = "not found"
	case http.StatusRequestEntityTooLarge:
		message = "request too large"
	case http.StatusServiceUnavailable:
		message = "service unavailable"
	case http.StatusBadGateway:
		message = "upstream unavailable"
	case http.StatusInternalServerError:
		message = "internal server error"
	}
	http.Error(w, message, status)
}

func logInternalError(operation string, err error) {
	if err != nil {
		log.Printf("localhttps: %s: %v", operation, err)
	}
}
