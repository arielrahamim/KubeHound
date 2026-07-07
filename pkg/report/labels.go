package report

// Entity type labels, matching the vertex labels written by the graph builder.
const (
	typeContainer     = "Container"
	typePod           = "Pod"
	typePermissionSet = "PermissionSet"
	typeIdentity      = "Identity"
	typeNode          = "Node"
	typeEndpoint      = "Endpoint"
	typeVolume        = "Volume"
)

// Attack vector names that aren't already covered by an entity type label above.
const (
	vectorEscape = "Escape"
	vectorToken  = "Token"
	vectorHost   = "Host"
	vectorOther  = "Other"
)

// Edge (attack technique) labels referenced from more than one place — the catalog,
// the vector mapping, and their tests — kept as constants so a typo fails to compile
// rather than silently falling through to "Other" or missing an AttackCatalog entry.
const (
	techCeNsenter        = "CE_NSENTER"
	techCePrivMount      = "CE_PRIV_MOUNT"
	techContainerAttach  = "CONTAINER_ATTACH"
	techRoleBind         = "ROLE_BIND"
	techSharePSNamespace = "SHARE_PS_NAMESPACE"
	techTokenSteal       = "TOKEN_STEAL"
	techVolumeAccess     = "VOLUME_ACCESS"
)
