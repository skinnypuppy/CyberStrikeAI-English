package app

import (
	"context"
	"fmt"
	"strings"

	"cyberstrike-ai/internal/asm"
	"cyberstrike-ai/internal/authctx"
	"cyberstrike-ai/internal/database"
	"cyberstrike-ai/internal/mcp"
	"cyberstrike-ai/internal/mcp/builtin"

	"go.uber.org/zap"
)

const asmAgentContinuationMCPGuidance = "Each ASM resource has its Agent linkage policy configured by the user on the ASM scan page; agent_continuation returned by asm_list_resources is the currently effective setting. After the Agent/MCP dispatches a task, the system tracks the scan in the background and resumes the source conversation per that policy once results and screenshots are localized. If the user stops the source conversation, ASM linkages not yet triggered by that conversation are cancelled permanently and must not be restarted. After a task is created, do not call sleep to wait, and do not poll task status in a loop; only make a single bounded status query when the user explicitly asks for immediate progress."

func registerASMTools(server *mcp.Server, service *asm.Service, db *database.DB, logger *zap.Logger) {
	if server == nil || service == nil {
		return
	}

	register := func(tool mcp.Tool, run func(context.Context, map[string]interface{}) (interface{}, error)) {
		server.RegisterTool(tool, func(ctx context.Context, args map[string]interface{}) (*mcp.ToolResult, error) {
			value, err := run(ctx, args)
			if err != nil {
				if logger != nil {
					logger.Warn("ASM MCP tool call failed", zap.String("tool", tool.Name), zap.Error(err))
				}
				return textResult("Error: "+err.Error(), true), nil
			}
			return textResult(asm.MarshalResult(value), false), nil
		})
	}

	register(mcp.Tool{
		Name: builtin.ToolASMListResources, ShortDescription: "List available ASM connections and Agent linkage settings",
		Description: "List enabled ASM resources with sanitized credentials, including type, connection status, capabilities, and Agent linkage settings. Call this before dispatching ASM tasks to choose a resource_id." + asmAgentContinuationMCPGuidance,
		InputSchema: map[string]interface{}{"type": "object", "properties": map[string]interface{}{}},
	}, func(_ context.Context, _ map[string]interface{}) (interface{}, error) {
		return service.ListResources(true)
	})

	resourceSchema := func(extra map[string]interface{}, required ...string) map[string]interface{} {
		properties := map[string]interface{}{"resource_id": map[string]interface{}{"type": "string", "description": "ASM resource ID returned by asm_list_resources"}}
		for key, value := range extra {
			properties[key] = value
		}
		allRequired := append([]string{"resource_id"}, required...)
		return map[string]interface{}{"type": "object", "properties": properties, "required": allRequired}
	}

	register(mcp.Tool{
		Name: builtin.ToolASMTestConnection, ShortDescription: "Test ASM connection",
		Description: "Verify that the address and credentials of the specified ASM work, and update the resource connection status. Does not create scan tasks.",
		InputSchema: resourceSchema(nil),
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		return service.TestConnection(ctx, asmStringArg(args, "resource_id"))
	})

	register(mcp.Tool{
		Name: builtin.ToolASMGetTaskProfile, ShortDescription: "Read ASM task creation profile",
		Description: "Read the fixed versions, task modes, available fields, enums, defaults, dependencies, and dynamic option categories of the specified ASM. Call this before creating a task to avoid passing invalid fields to the wrong platform.",
		InputSchema: resourceSchema(nil),
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		return service.GetTaskProfile(ctx, asmStringArg(args, "resource_id"))
	})

	register(mcp.Tool{
		Name: builtin.ToolASMListTaskOptions, ShortDescription: "Query ASM dynamic task options",
		Description: "Query platform-realtime policies, engines, dictionaries, port dictionaries, nodes, templates, plugins, POCs, or weak-password plugins by category; ARL distinguishes the two plugin types via pocs and brute_plugins. kind=template_presets returns CyberStrikeAI's built-in presets: quick probe, information gathering, vulnerability sweep, and full scan; each provider_config is the exact configuration of the current resource platform, and mcp_usage gives creation and dispatch parameters - the Agent should compare these before choosing a preset_id. kind also accepts all to page through every list-type category in bulk; ARL policy_detail and ScopeSentry template_detail require an id to query upstream template details separately. The capability_summary returned in ScopeSentry details is the authoritative port/capability basis, and its verification_token must be passed to asm_create_task. Do not infer 'full-featured' or 'all ports' from template names alone.",
		InputSchema: resourceSchema(map[string]interface{}{
			"kind":      map[string]interface{}{"type": "string", "description": "Dynamic option category; pass all to query one page per list-type category using page/page_size"},
			"query":     map[string]interface{}{"type": "string", "description": "Filter by name or keyword"},
			"id":        map[string]interface{}{"type": "string", "description": "Upstream ID used for detail queries"},
			"page":      map[string]interface{}{"type": "integer", "minimum": 1},
			"page_size": map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 100},
		}, "kind"),
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		return service.ListTaskOptions(ctx, asmStringArg(args, "resource_id"), asm.TaskOptionFilter{
			Kind: asmStringArg(args, "kind"), Query: asmStringArg(args, "query"), ID: asmStringArg(args, "id"),
			Page: asmIntArg(args, "page"), PageSize: asmIntArg(args, "page_size"),
		})
	})

	register(mcp.Tool{
		Name: builtin.ToolASMCreateTemplate, ShortDescription: "Create ASM scan template or policy",
		Description: "Create a scan policy on the ARL upstream, or a scan template on the ScopeSentry upstream. Before custom creation you must call asm_get_task_profile and strictly use the template_create_options returned by the current provider; ARL must not use ScopeSentry's ports, concurrency, enabled_capabilities, or poc_ids - use port_scan_type/port_custom, port_parallelism, the native capability switches, and poc_selection/brute_selection instead. Prefer calling asm_list_task_options(kind=template_presets) first for the four-tier built-in presets and then passing only preset_id; built-in presets are fixed, auditable, and repeatably calibratable, and options may not be overridden at the same time. ARL vulnerability sweep selects all installed POCs in realtime; full scan also selects all installed weak-password plugins, and repeated calls repair configuration drift of same-named legacy policies. ScopeSentry custom templates use only available_template_capabilities; installed plugins not enabled on the base template are filled in automatically, and arbitrary plugin command lines are still rejected. If the upstream rejects a field, re-read the profile and correct it - silently dropping user-requested options is forbidden. On success template_id is returned uniformly; ARL returns effective_policy and template_verified, ScopeSentry returns capability_summary and verification_token. LunaFox and legacy XingRin use the upstream workflow Profile / engine-controlled configuration and have no native template creation yet.",
		InputSchema: resourceSchema(map[string]interface{}{
			"preset_id": map[string]interface{}{
				"type": "string", "enum": []string{"quick_discovery", "information_collection", "vulnerability_assessment", "full_scan"},
				"description": "Built-in scan preset; name may be omitted, and options/base_template_id must not be passed together with it",
			},
			"name":             map[string]interface{}{"type": "string", "minLength": 1, "maxLength": 150, "description": "Required for a custom ARL policy or ScopeSentry template; must be omitted when preset_id is used"},
			"base_template_id": map[string]interface{}{"type": "string", "description": "ScopeSentry only: base template ID returned by templates; leave empty to clone default. Must not be passed to ARL"},
			"options": map[string]interface{}{
				"type": "object", "additionalProperties": false,
				"description": "Controlled union of platform-native template fields; based on asm_get_task_profile.template_create_options, pass only fields the current ASM supports",
				"properties": map[string]interface{}{
					"enabled_capabilities": map[string]interface{}{
						"type": "array", "description": "ScopeSentry only: enable the specified capabilities; for ARL use the native boolean fields such as domain_brute, port_scan, service_detection, site_identify",
						"items": map[string]interface{}{"type": "string", "enum": []string{
							"subdomain_discovery", "subdomain_takeover", "port_scan", "service_fingerprint", "site_identify",
							"site_capture", "tls_probe", "url_scan", "web_crawler", "sensitive_scan", "directory_scan",
							"vulnerability_scan", "passive_scan", "asset_handle",
						}}, "uniqueItems": true,
					},
					"ports":        map[string]interface{}{"type": "string", "description": "ScopeSentry only: port expression, e.g. 1-65535. For ARL use port_scan_type=custom with port_custom"},
					"concurrency":  map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 200, "description": "ScopeSentry only: port scan concurrency. For ARL use port_parallelism"},
					"site_capture": map[string]interface{}{"type": "boolean", "description": "ARL/ScopeSentry: whether to take site screenshots"},
					"tls_probe":    map[string]interface{}{"type": "boolean", "description": "ScopeSentry only: whether to run TLS probing; the ARL counterpart is controlled by ssl_cert"},
					"poc_ids":      map[string]interface{}{"type": "array", "description": "ScopeSentry only: upstream POC IDs to use; for ARL use poc_selection=all to select all installed POCs", "maxItems": 500, "items": map[string]interface{}{"type": "string", "maxLength": 200}},

					"domain_brute":           map[string]interface{}{"type": "boolean", "description": "ARL only: enable subdomain bruteforce"},
					"domain_brute_type":      map[string]interface{}{"type": "string", "enum": []string{"test", "big"}, "description": "ARL only: subdomain dictionary level"},
					"alt_dns":                map[string]interface{}{"type": "boolean", "description": "ARL only: smart DNS dictionary generation"},
					"arl_search":             map[string]interface{}{"type": "boolean", "description": "ARL only: history query"},
					"dns_query_plugin":       map[string]interface{}{"type": "boolean", "description": "ARL only: domain query plugin"},
					"port_scan":              map[string]interface{}{"type": "boolean", "description": "ARL only: enable port scanning"},
					"port_scan_type":         map[string]interface{}{"type": "string", "enum": []string{"test", "top100", "top1000", "all", "custom"}, "description": "ARL only: port range preset; when specifying ports use custom and fill in port_custom"},
					"port_custom":            map[string]interface{}{"type": "string", "maxLength": 500, "description": "ARL only: custom port expression; only digits, commas, hyphens, and whitespace allowed"},
					"exclude_ports":          map[string]interface{}{"type": "string", "maxLength": 500, "description": "ARL only: excluded port expression"},
					"host_timeout_type":      map[string]interface{}{"type": "string", "enum": []string{"default", "custom"}, "description": "ARL only: host timeout mode"},
					"host_timeout":           map[string]interface{}{"type": "integer", "minimum": 60, "maximum": 7200, "description": "ARL only: host timeout in seconds"},
					"port_parallelism":       map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 512, "description": "ARL only: port scan concurrency"},
					"port_min_rate":          map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 10000, "description": "ARL only: port scan minimum packet rate"},
					"service_detection":      map[string]interface{}{"type": "boolean", "description": "ARL only: service detection"},
					"os_detection":           map[string]interface{}{"type": "boolean", "description": "ARL only: OS detection"},
					"ssl_cert":               map[string]interface{}{"type": "boolean", "description": "ARL only: SSL certificate fetching"},
					"skip_scan_cdn_ip":       map[string]interface{}{"type": "boolean", "description": "ARL only: skip CDN IPs"},
					"site_identify":          map[string]interface{}{"type": "boolean", "description": "ARL only: site identification"},
					"search_engines":         map[string]interface{}{"type": "boolean", "description": "ARL only: search engine queries"},
					"site_spider":            map[string]interface{}{"type": "boolean", "description": "ARL only: site crawler"},
					"nuclei_scan":            map[string]interface{}{"type": "boolean", "description": "ARL only: nuclei invocation"},
					"web_info_hunter":        map[string]interface{}{"type": "boolean", "description": "ARL only: WIH invocation"},
					"file_leak":              map[string]interface{}{"type": "boolean", "description": "ARL only: file exposure detection"},
					"npoc_service_detection": map[string]interface{}{"type": "boolean", "description": "ARL only: NPoC service probing"},
					"scope_id":               map[string]interface{}{"type": "string", "description": "ARL only: linked asset scope ID"},
					"poc_selection":          map[string]interface{}{"type": "string", "enum": []string{"none", "all"}, "description": "ARL only: whether to select all installed POCs"},
					"brute_selection":        map[string]interface{}{"type": "string", "enum": []string{"none", "all"}, "description": "ARL only: whether to select all installed weak-password plugins"},
				},
			},
		}),
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		options, _ := args["options"].(map[string]interface{})
		return service.CreateTemplate(ctx, asmStringArg(args, "resource_id"), asm.TemplateRequest{
			Name: asmStringArg(args, "name"), PresetID: asmStringArg(args, "preset_id"), BaseTemplateID: asmStringArg(args, "base_template_id"), Options: options,
		})
	})

	optionProperties := map[string]interface{}{}
	for _, name := range []string{"domain_brute", "port_scan", "service_detection", "service_brute", "os_detection", "site_identify", "site_capture", "file_leak", "search_engines", "site_spider", "arl_search", "alt_dns", "ssl_cert", "dns_query_plugin", "skip_scan_cdn_ip", "nuclei_scan", "findvhost", "web_info_hunter"} {
		optionProperties[name] = map[string]interface{}{"type": "boolean"}
	}
	for _, name := range []string{
		"subdomain_discovery", "subdomain_bruteforce", "subdomain_permutation", "subdomain_resolve", "port_scan_passive",
		"directory_scan", "url_fetch", "dalfox_scan", "all_nodes", "scheduled", "tls_probe",
		"website_discovery", "fingerprint_detection", "url_collection", "screenshot", "nuclei_vulnerability",
	} {
		optionProperties[name] = map[string]interface{}{"type": "boolean"}
	}
	optionProperties["scan_workflow"] = map[string]interface{}{"type": "string", "description": "LunaFox only: workflow ID or scanWorkflows/{id}; default default"}
	optionProperties["input_source"] = map[string]interface{}{"type": "string", "enum": []string{"scanSnapshot", "targetInventory"}, "description": "LunaFox only: scan input source; default scanSnapshot"}
	optionProperties["agent"] = map[string]interface{}{"type": "string", "description": "LunaFox only: optionally specify the execution node agents/{id}"}
	optionProperties["port_mode"] = map[string]interface{}{"type": "string", "enum": []string{"top", "custom", "top-and-custom"}, "description": "LunaFox only: port scan mode"}
	optionProperties["subdomain_resolvers"] = map[string]interface{}{"type": "string", "description": "LunaFox only: DNS resolver dictionary filename or wordlists/{id}"}
	optionProperties["nuclei_scan_targets"] = map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string", "enum": []string{"website", "endpoint"}}, "description": "LunaFox only: Nuclei scan target source"}
	optionProperties["task_mode"] = map[string]interface{}{"type": "string", "enum": []string{"direct", "policy"}, "description": "ARL dispatch mode: direct = custom scan directly; policy = use an existing ARL policy template"}
	optionProperties["policy_id"] = map[string]interface{}{"type": "string", "description": "Required in ARL policy mode; the policy template ID returned by asm_list_task_options(kind=policies)"}
	optionProperties["task_tag"] = map[string]interface{}{
		"type": "string", "enum": []string{"task", "risk_cruising"},
		"description": "Only available in ARL policy mode; must not be passed in direct mode",
	}
	optionProperties["result_set_id"] = map[string]interface{}{
		"type": "string", "description": "Only available in ARL policy risk-sweep mode; must not be passed in direct mode",
	}
	optionProperties["domain_brute_type"] = map[string]interface{}{"type": "string", "enum": []string{"test", "big"}}
	optionProperties["port_scan_type"] = map[string]interface{}{"type": "string", "enum": []string{"test", "top100", "top1000", "all"}}
	optionProperties["engine_ids"] = map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "integer"}, "maxItems": 20}
	for _, name := range []string{"subdomain_wordlist", "directory_wordlist", "nuclei_severity", "nuclei_tags", "template_id", "ignore", "duplicates", "target_source", "cycle_type", "source_search"} {
		optionProperties[name] = map[string]interface{}{"type": "string"}
	}
	optionProperties["duplicates"] = map[string]interface{}{"type": "string", "enum": []string{"None", "subdomain"}}
	optionProperties["target_source"] = map[string]interface{}{"type": "string", "enum": []string{"general", "project", "asset", "RootDomain", "subdomain"}}
	optionProperties["cycle_type"] = map[string]interface{}{"type": "string", "enum": []string{"daily", "ndays", "nhours", "weekly", "monthly"}}
	for _, name := range []string{"fingerprint_libraries", "screenshot_sources", "nuclei_template_repos", "node_names", "project_ids"} {
		optionProperties[name] = map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}}
	}
	optionProperties["template_verification_token"] = map[string]interface{}{"type": "string", "description": "verification_token returned by ScopeSentry template_detail; required when template_id is used"}
	optionProperties["required_port_scope"] = map[string]interface{}{"type": "string", "enum": []string{"all", "top1000", "top100", "custom"}, "description": "ScopeSentry template port-scope assertion; pass all when the user requests all ports"}
	optionProperties["required_capabilities"] = map[string]interface{}{
		"type": "array", "description": "Capabilities explicitly requested by the user for ScopeSentry; should come from asm_get_task_profile.available_template_capabilities and each item is validated against upstream template details before creation",
		"items": map[string]interface{}{"type": "string", "enum": []string{
			"subdomain_discovery", "subdomain_takeover", "port_scan", "service_fingerprint", "site_identify",
			"site_capture", "tls_probe", "url_scan", "web_crawler", "sensitive_scan", "directory_scan",
			"vulnerability_scan", "passive_scan", "asset_handle",
		}},
	}
	optionProperties["ports"] = map[string]interface{}{"type": "string", "description": "Comma-separated ports or port ranges, when the adapter supports it"}
	for _, name := range []string{"top_ports", "directory_concurrency", "request_timeout", "crawl_depth", "hour", "minute", "day", "week"} {
		optionProperties[name] = map[string]interface{}{"type": "integer"}
	}
	optionProperties["hour"] = map[string]interface{}{"type": "integer", "minimum": 0, "maximum": 23}
	optionProperties["minute"] = map[string]interface{}{"type": "integer", "minimum": 0, "maximum": 59}
	optionProperties["day"] = map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 31}
	optionProperties["week"] = map[string]interface{}{"type": "integer", "minimum": 0, "maximum": 6}
	optionProperties["source_limit"] = map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 100000}
	optionProperties["source_filter"] = map[string]interface{}{"type": "object", "additionalProperties": map[string]interface{}{"type": "array"}}
	optionProperties["rate_limit"] = map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 1000}
	optionProperties["concurrency"] = map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 200}

	register(mcp.Tool{
		Name: builtin.ToolASMCreateTask, ShortDescription: "Dispatch a scan task to the ASM; the system waits in the background per the resource linkage settings. Do not sleep or poll in a loop",
		Description: "Create an asset discovery task on the specified ASM. Call only when the user explicitly authorizes the target and requests a scan; if the current conversation is bound to a project, targets must satisfy the project's test scope and exclusion boundaries. Call asm_get_task_profile first, then query the realtime options you need." + asmAgentContinuationMCPGuidance + "agent_continuation in the success response states whether this task is bound, the current policy, and how to wait afterwards. ARL supports task_mode=direct for a directly customized scan, or task_mode=policy with a policy_id fetched live from policies to use a policy template; the two modes must not be mixed. LunaFox (successor of XingRin) reads the upstream realtime Profile via scan_workflow and resolves wordlists/{id} automatically; the default workflow needs nuclei_scan=true to enable Nuclei vulnerability detection. For multiple targets, both LunaFox and legacy XingRin return several remote subtasks - history_records, local_task_ids, and remote_task_ids in the success response are the complete persisted lists, while local_task_id remains only for backward compatibility. With ScopeSentry template_id, you must first query template_detail separately and pass back template_verification_token; pass required_port_scope=all when the user requests all ports, and list requested features one by one in required_capabilities. The MCP validates before creating upstream; effective_template in the success response is the final configuration basis - never claim 'full-featured' based on task or template names alone.",
		InputSchema: resourceSchema(map[string]interface{}{
			"name":    map[string]interface{}{"type": "string", "description": "Task name"},
			"target":  map[string]interface{}{"type": "string", "description": "Authorized domains, IPs, or CIDRs; pass multiple targets in the space/newline format the ASM supports"},
			"options": map[string]interface{}{"type": "object", "properties": optionProperties, "additionalProperties": false},
		}, "target"),
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		target := asmStringArg(args, "target")
		projectID := ""
		if db != nil {
			boundProjectID, scoped, scopeErr := agentAssetProjectScope(db, ctx)
			if scopeErr != nil {
				return nil, scopeErr
			}
			if scoped {
				projectID = boundProjectID
				if err := asm.ValidateProjectTargetScope(db, projectID, target); err != nil {
					return nil, err
				}
			}
		}
		options, _ := args["options"].(map[string]interface{})
		conversationID, ownerUserID := mcp.MCPConversationIDFromContext(ctx), ""
		if principal, ok := authctx.PrincipalFromContext(ctx); ok {
			ownerUserID = principal.UserID
		}
		return service.CreateTask(ctx, asmStringArg(args, "resource_id"), asm.TaskRequest{
			Name: asmStringArg(args, "name"), Target: target, Options: options,
			ProjectID: projectID, ConversationID: conversationID, OwnerUserID: ownerUserID,
		})
	})

	register(mcp.Tool{
		Name: builtin.ToolASMListTasks, ShortDescription: "List ASM tasks with pagination",
		Description: "List scan tasks on the specified ASM with pagination, filterable by task ID, name, target, and status. For explicit user queries or locating results after resuming a conversation; do not poll in a loop or sleep right after creating a task.",
		InputSchema: resourceSchema(map[string]interface{}{
			"task_id": map[string]interface{}{"type": "string"}, "name": map[string]interface{}{"type": "string"},
			"target": map[string]interface{}{"type": "string"}, "status": map[string]interface{}{"type": "string"},
			"page": map[string]interface{}{"type": "integer", "minimum": 1}, "page_size": map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 100},
		}),
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		return service.ListTasks(ctx, asmStringArg(args, "resource_id"), asm.TaskFilter{
			TaskID: asmStringArg(args, "task_id"), Name: asmStringArg(args, "name"), Target: asmStringArg(args, "target"), Status: asmStringArg(args, "status"),
			Page: asmIntArg(args, "page"), PageSize: asmIntArg(args, "page_size"),
		})
	})

	register(mcp.Tool{
		Name: builtin.ToolASMGetTask, ShortDescription: "Read ASM task details",
		Description: "Read scan status, statistics, and task options by CyberStrikeAI local task ID (asmtask_...) or provider remote task ID. For explicit on-demand progress queries; do not call in a loop or sleep right after creation - the background linkage resumes the source conversation once results are localized.",
		InputSchema: resourceSchema(map[string]interface{}{"task_id": map[string]interface{}{"type": "string"}}, "task_id"),
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		return service.GetTask(ctx, asmStringArg(args, "resource_id"), asmStringArg(args, "task_id"))
	})

	register(mcp.Tool{
		Name: builtin.ToolASMListAssets, ShortDescription: "Read ASM findings with pagination",
		Description: "Read ASM findings from the CyberStrikeAI local database with pagination by result type; task_id accepts a local task ID (asmtask_...) or provider remote task ID. After a task completes, results are fully synced from upstream automatically; if the requested type is missing locally, the first call syncs it first. task_id is required; call asm_get_task_profile first to read the provider-specific result_types.",
		InputSchema: resourceSchema(map[string]interface{}{
			"task_id":    map[string]interface{}{"type": "string"},
			"asset_type": map[string]interface{}{"type": "string", "enum": []string{"site", "domain", "ip", "cert", "service", "fileleak", "url", "vulnerability", "npoc_service", "cip", "nuclei_result", "stat_finger", "wih", "directory", "screenshot", "crawler", "sensitive", "takeover"}, "description": "Must be an ID supported by the current platform in asm_get_task_profile.result_types"},
			"query":      map[string]interface{}{"type": "string"},
			"page":       map[string]interface{}{"type": "integer", "minimum": 1}, "page_size": map[string]interface{}{"type": "integer", "minimum": 1, "maximum": 100},
		}, "task_id"),
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		resourceID, taskID := asmStringArg(args, "resource_id"), asmStringArg(args, "task_id")
		result, err := service.ListAssets(ctx, resourceID, asm.AssetFilter{
			TaskID: taskID, Type: asmStringArg(args, "asset_type"), Query: asmStringArg(args, "query"),
			Page: asmIntArg(args, "page"), PageSize: asmIntArg(args, "page_size"),
		})
		if err != nil {
			return nil, err
		}
		view, ok := result.(asm.TaskResultsView)
		if !ok {
			return result, nil
		}
		conversationID := mcp.MCPConversationIDFromContext(ctx)
		consumption, consumeErr := service.MarkAgentTaskResultConsumed(conversationID, resourceID, taskID, builtin.ToolASMListAssets, view)
		if consumeErr != nil {
			if logger != nil {
				logger.Warn("Failed to log agent-initiated ASM result read", zap.String("conversation_id", conversationID), zap.String("task_id", taskID), zap.Error(consumeErr))
			}
		} else if consumption.Consumed {
			view.AgentContinuation = &consumption
		}
		return view, nil
	})

	register(mcp.Tool{
		Name: builtin.ToolASMStopTask, ShortDescription: "Stop ASM scan task",
		Description: "Stop the specified ASM scan task. This changes the remote task state; call only when the user explicitly asks to stop.",
		InputSchema: resourceSchema(map[string]interface{}{"task_id": map[string]interface{}{"type": "string"}}, "task_id"),
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		return service.StopTask(ctx, asmStringArg(args, "resource_id"), asmStringArg(args, "task_id"))
	})

	register(mcp.Tool{
		Name: builtin.ToolASMManageTask, ShortDescription: "Manage ASM tasks; restart/resume waits in the background. Do not sleep or poll in a loop",
		Description: "Perform platform-supported actions: restart, resume, delete, or sync results. restart/resume binds the current MCP conversation per resource-level Agent linkage settings, and the system waits in the background for result localization; do not sleep or poll after success. sync_results pulls all supported result types from upstream and replaces the local CyberStrikeAI snapshot; other actions change the remote task state.",
		InputSchema: resourceSchema(map[string]interface{}{
			"action":  map[string]interface{}{"type": "string", "enum": []string{"restart", "resume", "delete", "sync_results"}},
			"task_id": map[string]interface{}{"type": "string"},
			"options": map[string]interface{}{
				"type": "object",
				"properties": map[string]interface{}{
					"delete_results": map[string]interface{}{"type": "boolean"},
					"scope_id":       map[string]interface{}{"type": "string"},
				},
				"additionalProperties": false,
			},
		}, "action", "task_id"),
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		options, _ := args["options"].(map[string]interface{})
		conversationID, ownerUserID := mcp.MCPConversationIDFromContext(ctx), ""
		if principal, ok := authctx.PrincipalFromContext(ctx); ok {
			ownerUserID = principal.UserID
		}
		return service.ManageTask(ctx, asmStringArg(args, "resource_id"), asm.TaskManageRequest{
			Action: asmStringArg(args, "action"), TaskID: asmStringArg(args, "task_id"), Options: options,
			ConversationID: conversationID, OwnerUserID: ownerUserID,
		})
	})

	register(mcp.Tool{
		Name: builtin.ToolASMImportAssets, ShortDescription: "Bulk-import discovered ASM assets into the unified asset library",
		Description: "Deduplicate and import completed/localized ASM task results (site/service/ip/domain) into the unified asset library, optionally creating a project asset collection for direct use by deep assessments or batch tasks. If the current conversation is bound to a project, records are filed under it automatically.",
		InputSchema: resourceSchema(map[string]interface{}{
			"task_id":           map[string]interface{}{"type": "string", "description": "Local task ID (asmtask_...) or remote task ID"},
			"project_id":        map[string]interface{}{"type": "string", "description": "Optional: owning project ID; project-bound conversations use the current project automatically"},
			"collection_name":   map[string]interface{}{"type": "string", "description": "Optional: asset collection name to create in the project at the same time"},
			"create_collection": map[string]interface{}{"type": "boolean", "description": "Whether to create the asset collection in the target project automatically"},
			"asset_types": map[string]interface{}{
				"type": "array", "items": map[string]interface{}{"type": "string", "enum": []string{"site", "service", "ip", "domain", "npoc_service"}},
			},
		}, "task_id"),
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		projectID := asmStringArg(args, "project_id")
		if db != nil {
			boundProjectID, scoped, err := agentAssetProjectScope(db, ctx)
			if err != nil {
				return nil, err
			}
			if scoped {
				if projectID != "" && projectID != boundProjectID {
					return nil, fmt.Errorf("Asset target project differs from the project bound to the current conversation")
				}
				projectID = boundProjectID
			}
		}
		owner, allowGlobal := "", false
		if principal, ok := authctx.PrincipalFromContext(ctx); ok {
			owner = principal.UserID
			allowGlobal = principal.ScopeFor("asset:write") == database.RBACScopeAll
		}
		createCol, _ := args["create_collection"].(bool)
		return service.ImportTaskAssets(ctx, asm.ImportTaskAssetsRequest{
			ResourceID:       asmStringArg(args, "resource_id"),
			TaskID:           asmStringArg(args, "task_id"),
			ProjectID:        projectID,
			CollectionName:   asmStringArg(args, "collection_name"),
			CreateCollection: createCol,
			AssetTypes:       asmStringSliceArg(args, "asset_types"),
			OwnerUserID:      owner,
			AllowGlobal:      allowGlobal,
		})
	})

	register(mcp.Tool{
		Name: builtin.ToolASMImportVulnerabilities, ShortDescription: "Deduplicate and import ASM-detected vulnerabilities into vulnerability management",
		Description: "Import risk records localized from the ASM task (vulnerabilities/Nuclei/subdomain takeover, etc.) into vulnerability management with fingerprint deduplication, for one-click retesting later or as deep-assessment references. If the current conversation is bound to a project, records are filed under it automatically.",
		InputSchema: resourceSchema(map[string]interface{}{
			"task_id":           map[string]interface{}{"type": "string", "description": "Local task ID (asmtask_...) or remote task ID"},
			"project_id":        map[string]interface{}{"type": "string", "description": "Optional: owning project ID; project-bound conversations use the current project automatically"},
			"min_severity":      map[string]interface{}{"type": "string", "enum": []string{"info", "low", "medium", "high", "critical"}},
			"include_exposures": map[string]interface{}{"type": "boolean", "description": "Also import sensitive file exposure and sensitive information disclosure (fileleak/sensitive)"},
			"result_types": map[string]interface{}{
				"type": "array", "items": map[string]interface{}{"type": "string", "enum": []string{"vulnerability", "nuclei_result", "takeover", "fileleak", "sensitive"}},
			},
		}, "task_id"),
	}, func(ctx context.Context, args map[string]interface{}) (interface{}, error) {
		projectID := asmStringArg(args, "project_id")
		if db != nil {
			boundProjectID, scoped, err := agentAssetProjectScope(db, ctx)
			if err != nil {
				return nil, err
			}
			if scoped {
				if projectID != "" && projectID != boundProjectID {
					return nil, fmt.Errorf("Vulnerability target project differs from the project bound to the current conversation")
				}
				projectID = boundProjectID
			}
		}
		owner := ""
		if principal, ok := authctx.PrincipalFromContext(ctx); ok {
			owner = principal.UserID
		}
		includeExp, _ := args["include_exposures"].(bool)
		return service.ImportTaskVulnerabilities(ctx, asm.ImportTaskVulnerabilitiesRequest{
			ResourceID:       asmStringArg(args, "resource_id"),
			TaskID:           asmStringArg(args, "task_id"),
			ProjectID:        projectID,
			ConversationID:   mcp.MCPConversationIDFromContext(ctx),
			ResultTypes:      asmStringSliceArg(args, "result_types"),
			MinSeverity:      asmStringArg(args, "min_severity"),
			IncludeExposures: includeExp,
			OwnerUserID:      owner,
		})
	})
}

func asmStringArg(args map[string]interface{}, key string) string {
	if args == nil {
		return ""
	}
	value, exists := args[key]
	if !exists || value == nil {
		return ""
	}
	return strings.TrimSpace(fmt.Sprint(value))
}

func asmStringSliceArg(args map[string]interface{}, key string) []string {
	if args == nil {
		return nil
	}
	raw, exists := args[key]
	if !exists || raw == nil {
		return nil
	}
	switch typed := raw.(type) {
	case []string:
		return typed
	case []interface{}:
		out := make([]string, 0, len(typed))
		for _, item := range typed {
			if s := strings.TrimSpace(fmt.Sprint(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func asmIntArg(args map[string]interface{}, key string) int {
	value, exists := args[key]
	if !exists {
		return 0
	}
	switch number := value.(type) {
	case int:
		return number
	case int64:
		return int(number)
	case float64:
		return int(number)
	default:
		var parsed int
		_, _ = fmt.Sscanf(fmt.Sprint(value), "%d", &parsed)
		return parsed
	}
}
