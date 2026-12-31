package handler

// addAgentRunSpec reuses each synchronous request schema without changing it.
func addAgentRunSpec(spec map[string]interface{}) {
	paths := spec["paths"].(map[string]interface{})
	for _, base := range []string{"/api/agent", "/api/multi-agent"} {
		original := paths[base].(map[string]interface{})["post"].(map[string]interface{})
		paths[base+"/runs"] = map[string]interface{}{"post": map[string]interface{}{
			"tags": []string{"conversation interaction"}, "summary": "submit conversation task asynchronously", "description": "Returns 202 on receipt; client disconnects do not cancel the task. A user-isolated Idempotency-Key is required; the same key and request return the original receipt, different requests return 409. Query the final result via statusUrl; cancel via /api/agent-loop/cancel.",
			"requestBody": original["requestBody"],
			"parameters":  []map[string]interface{}{{"in": "header", "name": "Idempotency-Key", "required": true, "schema": map[string]interface{}{"type": "string", "minLength": 1, "maxLength": 200}}},
			"responses":   map[string]interface{}{"202": map[string]interface{}{"description": "Received: runId, conversationId, assistantMessageId, status, statusUrl; Location is the query address"}, "400": map[string]interface{}{"description": "invalid parameter or mode"}, "403": map[string]interface{}{"description": "no permission"}, "409": map[string]interface{}{"description": "idempotency key payload conflict or conversation is executing"}, "500": map[string]interface{}{"description": "failed to accept record"}},
		}}
		paths[base+"/runs/{runId}"] = map[string]interface{}{"get": map[string]interface{}{
			"tags": []string{"conversation interaction"}, "summary": "query async conversation task", "description": "Returns persistent status, result, session and message identifiers, and times. Tasks unfinished after a service restart are interrupted and not replayed automatically.",
			"parameters": []map[string]interface{}{{"in": "path", "name": "runId", "required": true, "schema": map[string]interface{}{"type": "string"}}},
			"responses":  map[string]interface{}{"200": map[string]interface{}{"description": "task status and results"}, "403": map[string]interface{}{"description": "no access to conversation"}, "404": map[string]interface{}{"description": "task does not exist"}},
		}}
	}
}
