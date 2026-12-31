# Role configuration files

This directory contains all role configuration files. Each role defines an AI
behavior pattern and its available tools.

## Creating a new role

Create a YAML file in the `roles/` directory using the following format:

**Method 1: explicit tool list (recommended)**
```yaml
name: Role Name
description: Role description
user_prompt: User prompt (prepended to user messages to steer AI behavior)
icon: "Icon (optional)"
tools:
    # Add the tools you need...
    # Important: include these core built-in MCP tools (vulnerabilities & knowledge base)
    - record_vulnerability
    - list_knowledge_risk_types
    - search_knowledge_base
```

**Method 2: inherit base tools (simplified)**
```yaml
name: Role Name
description: Role description
user_prompt: User prompt
tools: base
```

Fields:
- `name` - the role's display name (also its key)
- `description` - shown in role lists and pickers
- `user_prompt` - appended before the user message
- `icon` - optional emoji
- `enabled` - set `false` to hide the role
- `tools` - optional; omit to inherit the platform defaults

After saving, restart the server (or use the settings screen's role refresh)
for changes to take effect.
