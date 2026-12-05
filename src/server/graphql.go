package server

import "net/http"

func writeGraphQLJSON(w http.ResponseWriter, status int, response interface{}) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	writeJSON(w, response)
}

func writeGraphQLError(w http.ResponseWriter, code, message string) {
	writeGraphQLJSON(w, http.StatusOK, map[string]interface{}{
		"data": nil,
		"errors": []interface{}{map[string]interface{}{
			"message":    message,
			"extensions": map[string]string{"code": code},
		}},
	})
}
