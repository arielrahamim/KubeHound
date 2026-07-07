package report

// AttackRef is the bundled, offline reference for one KubeHound attack (edge). The
// text is curated from KubeHound's own attack documentation (docs/reference/attacks).
type AttackRef struct {
	Name   string
	Source string
	Target string
	What   string
	Why    string
	Fix    string
}

// AttackCatalog is keyed by edge label. It must cover every attack registered under
// pkg/kubehound/graph/edge (asserted by TestAttackCatalogComplete).
var AttackCatalog = map[string]AttackRef{
	"CE_MODULE_LOAD": {
		Name: "Container escape: load kernel module", Source: typeContainer, Target: typeNode,
		What: "A container holding CAP_SYS_MODULE loads a kernel module, running attacker code in the host kernel.",
		Why:  "Kernel modules execute in the host kernel, so isolation is irrelevant — this is full node takeover.",
		Fix:  "Drop CAP_SYS_MODULE, run unprivileged, and enforce a Restricted PodSecurity / seccomp profile.",
	},
	techCeNsenter: {
		Name: "Container escape: nsenter", Source: typeContainer, Target: typeNode,
		What: "A privileged, hostPID container uses nsenter to enter host PID 1's namespaces and spawn a shell on the node.",
		Why:  "privileged + hostPID exposes the host namespaces; nsenter then yields a root shell on the host.",
		Fix:  "Set privileged=false and hostPID=false; enforce Baseline/Restricted PodSecurity.",
	},
	techCePrivMount: {
		Name: "Container escape: mount host filesystem", Source: typeContainer, Target: typeNode,
		What: "A privileged container mounts the host block device and reads/writes the node filesystem.",
		Why:  "privileged grants raw device access; mounting the host disk lets the attacker plant code (cron, SSH keys).",
		Fix:  "Remove privileged, drop CAP_SYS_ADMIN, and block hostPath mounts via policy.",
	},
	"CE_SYS_PTRACE": {
		Name: "Container escape: SYS_PTRACE host process", Source: typeContainer, Target: typeNode,
		What: "With CAP_SYS_PTRACE and hostPID, a container attaches to and injects code into a host process.",
		Why:  "ptrace across the host PID namespace hijacks a host process, giving code execution on the node.",
		Fix:  "Drop CAP_SYS_PTRACE and set hostPID=false.",
	},
	"CE_UMH_CORE_PATTERN": {
		Name: "Container escape: core_pattern usermode helper", Source: typeContainer, Target: typeNode,
		What: "A privileged container rewrites /proc/sys/kernel/core_pattern to run a host binary when a process core-dumps.",
		Why:  "The core_pattern usermode helper executes on the host as root, escaping the container.",
		Fix:  "Remove privileged and write access to procfs; keep /proc read-only.",
	},
	"CE_VAR_LOG_SYMLINK": {
		Name: "Arbitrary host file read via /var/log symlink", Source: typeContainer, Target: typeNode,
		What: "A pod with a /var/log hostPath and pods/log access follows a symlink to read any file on the node.",
		Why:  "The kubelet reads pod logs as root; a symlink escapes the log directory to sensitive host files.",
		Fix:  "Avoid mounting host /var/log and restrict the pods/log RBAC verb.",
	},
	techContainerAttach: {
		Name: "Attach to running container", Source: typePod, Target: typeContainer,
		What: "With pod attach/debug rights, an attacker attaches an ephemeral container sharing the target's namespaces.",
		Why:  "kubectl debug --target shares the process namespace, giving direct control of the running container.",
		Fix:  "Restrict pods/attach and pods/ephemeralcontainers in RBAC.",
	},
	"ENDPOINT_EXPLOIT": {
		Name: "Exploit exposed endpoint", Source: typeEndpoint, Target: typeContainer,
		What: "A reachable service endpoint is exploited to gain code execution in the container behind it.",
		Why:  "Exposed listening endpoints widen the attack surface for lateral movement into the pod.",
		Fix:  "Minimize service exposure, enforce NetworkPolicies, and patch exposed applications.",
	},
	"EXPLOIT_HOST_READ": {
		Name: "Read sensitive file from host mount", Source: typeContainer, Target: typeNode,
		What: "A sensitive hostPath mount lets the container read node secrets (keys, tokens, kubeconfig).",
		Why:  "Mounting host paths exposes node credentials that pivot to the node and other pods.",
		Fix:  "Remove sensitive hostPath mounts; use readOnly and tightly scoped paths.",
	},
	"EXPLOIT_HOST_TRAVERSE": {
		Name: "Steal SA tokens via kubelet host mount", Source: typeVolume, Target: typeVolume,
		What: "A kubelet host mount (/var/lib/kubelet) exposes the projected service-account token of every co-located pod.",
		Why:  "Access to the kubelet pods directory yields tokens for all pods scheduled on the node.",
		Fix:  "Never mount /var/lib/kubelet or the node root; scope hostPath mounts tightly.",
	},
	"EXPLOIT_HOST_WRITE": {
		Name: "Write to sensitive host mount", Source: typeContainer, Target: typeNode,
		What: "A writable sensitive hostPath lets the container modify host files (cron, SSH, kubelet config).",
		Why:  "Writing host files runs attacker code on the node as root.",
		Fix:  "Make hostPath mounts readOnly or remove them; drop write capabilities.",
	},
	"IDENTITY_ASSUME": {
		Name: "Act as identity", Source: typeContainer, Target: typeIdentity,
		What: "A container or node assumes the Kubernetes identity (service account) it runs as.",
		Why:  "Controlling the workload grants its service-account identity and all bound permissions.",
		Fix:  "Set automountServiceAccountToken=false and grant least-privilege service accounts.",
	},
	"PERMISSION_DISCOVER": {
		Name: "Enumerate permissions", Source: typeIdentity, Target: typePermissionSet,
		What: "An identity enumerates the RBAC permissions granted to it.",
		Why:  "Discovering effective permissions reveals which follow-on attacks are possible.",
		Fix:  "Apply least-privilege RBAC so discovery yields little; avoid wildcard roles.",
	},
	"POD_ATTACH": {
		Name: "Attach to running pod", Source: typeNode, Target: typePod,
		What: "Node-level access allows attaching to the containers of pods scheduled on that node.",
		Why:  "A compromised node controls every pod (and its identity) running on it.",
		Fix:  "Reduce blast radius: isolate sensitive workloads onto dedicated nodes; harden node access.",
	},
	"POD_CREATE": {
		Name: "Create privileged pod", Source: typePermissionSet, Target: typeNode,
		What: "The pods/create permission is used to schedule a privileged pod that escapes to its node.",
		Why:  "Creating an arbitrary pod spec (privileged/hostPath) is equivalent to node code execution.",
		Fix:  "Restrict pods/create and enforce admission policy (PodSecurity/Kyverno) blocking privileged specs.",
	},
	"POD_EXEC": {
		Name: "Exec into running pod", Source: typePermissionSet, Target: typePod,
		What: "The pods/exec permission runs commands inside an existing pod.",
		Why:  "Exec grants a shell in the target pod with its identity and mounted secrets.",
		Fix:  "Restrict the pods/exec RBAC verb to a minimal set of principals.",
	},
	"POD_PATCH": {
		Name: "Patch running pod", Source: typePermissionSet, Target: typePod,
		What: "The pods/patch permission mutates a pod (e.g. its command/image) to run attacker code.",
		Why:  "Patching a pod spec lets an attacker take over the workload and its identity.",
		Fix:  "Restrict pods/patch; prefer immutable workloads managed via controllers.",
	},
	techRoleBind: {
		Name: "Create role binding", Source: typePermissionSet, Target: typePermissionSet,
		What: "Rights over (cluster)rolebindings are used to bind a more powerful role to a controlled identity.",
		Why:  "Binding a privileged role is a direct privilege-escalation to those permissions.",
		Fix:  "Restrict create/patch on rolebindings and clusterrolebindings; avoid escalate/bind grants.",
	},
	techSharePSNamespace: {
		Name: "Access container in shared process namespace", Source: typeContainer, Target: typeContainer,
		What: "shareProcessNamespace lets one container see and interact with sibling containers' processes.",
		Why:  "A shared PID namespace breaks isolation between containers in the same pod.",
		Fix:  "Set shareProcessNamespace=false unless strictly required.",
	},
	"TOKEN_BRUTEFORCE": {
		Name: "Brute-force SA token secret name", Source: typePermissionSet, Target: typeIdentity,
		What: "With get-by-name on secrets, an attacker guesses service-account token secret names to read them.",
		Why:  "Reading a token secret grants that service account's identity even without list rights.",
		Fix:  "Avoid get on secrets; use bound (non-secret) tokens; scope RBAC to named resources carefully.",
	},
	"TOKEN_LIST": {
		Name: "List SA token secrets", Source: typePermissionSet, Target: typeIdentity,
		What: "The secrets/list permission enumerates and reads service-account token secrets.",
		Why:  "Listing secrets exposes tokens for other identities, enabling impersonation.",
		Fix:  "Remove secrets/list from broad roles; prefer bound service-account tokens.",
	},
	techTokenSteal: {
		Name: "Steal SA token from volume", Source: typeVolume, Target: typeIdentity,
		What: "An accessible volume (projected token or host mount) yields a service-account API token.",
		Why:  "The stolen token authenticates to the API as that identity with its permissions.",
		Fix:  "Set automountServiceAccountToken=false; avoid host mounts exposing pod tokens.",
	},
	techVolumeAccess: {
		Name: "Access host volume", Source: typeNode, Target: typeVolume,
		What: "Node access reaches the backing volumes of pods on that node.",
		Why:  "Host-level volume access exposes pod data and mounted secrets.",
		Fix:  "Limit node access; encrypt sensitive data; minimize hostPath usage.",
	},
	"VOLUME_DISCOVER": {
		Name: "Enumerate mounted volumes", Source: typeContainer, Target: typeVolume,
		What: "A container enumerates the volumes mounted into it.",
		Why:  "Discovering mounts (tokens, host paths) reveals the next step toward escape or credential theft.",
		Fix:  "Mount only necessary volumes; avoid sensitive hostPath and automounted tokens.",
	},
}

// buildAttackCards returns the full catalog as cards, marking which attacks are
// present in the current cluster (with occurrence counts from the edge labels).
func buildAttackCards(techniqueCounts map[string]int64) []AttackCard {
	cards := make([]AttackCard, 0, len(AttackCatalog))
	for label, ref := range AttackCatalog {
		count := techniqueCounts[label]
		cards = append(cards, AttackCard{
			Label:   label,
			Name:    ref.Name,
			Vector:  vectorForTechnique(label),
			Source:  ref.Source,
			Target:  ref.Target,
			What:    ref.What,
			Why:     ref.Why,
			Fix:     ref.Fix,
			Present: count > 0,
			Count:   count,
		})
	}
	// Present attacks first (by count desc), then absent, each group alphabetical.
	sortAttackCards(cards)

	return cards
}
