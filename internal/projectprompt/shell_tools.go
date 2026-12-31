package projectprompt

// ShellExecExecuteGuidanceSection is appended to single/multi-agent system
// prompts: the division of labor between exec and execute (kept short).
func ShellExecExecuteGuidanceSection() string {
	return `Shell (exec/execute): prefer dedicated MCP tools when they exist; use exec for system commands (pipes, workdir, background &); use execute for scripts in skills/ (paired with read_file and skill); split multi-step scans into separate calls - chaining multiple scanners in one shell command is forbidden. Long scripts, request bodies, or payloads must first be written to the session working directory with write_file, then run via a short exec/execute command; embedding long content in command is forbidden. Downloads/temp files must be written to the "session working directory" named in the system prompt - do not use /tmp.`
}
