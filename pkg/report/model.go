package report

import (
	"sort"
	"strings"
)

// EntityTypeOrder is the fixed categorical order for entity types. Colors are
// assigned by this order and pinned to the entity, never by rank (dataviz rule).
var EntityTypeOrder = []string{
	typeContainer, typePod, typePermissionSet, typeIdentity, typeNode, typeEndpoint, typeVolume,
}

// VectorOrder is the fixed categorical order for attack vectors.
var VectorOrder = []string{
	vectorEscape, vectorToken, vectorHost, typePod, typeIdentity, typeEndpoint, typeVolume, vectorOther,
}

// vectorForTechnique maps a KubeHound edge label (attack technique) to its vector
// category. Most map by prefix; the non-prefixed labels are mapped explicitly so
// none fall into "Other".
func vectorForTechnique(tech string) string {
	switch tech {
	case techContainerAttach, techSharePSNamespace:
		// container/pod-level access techniques

		return typePod
	case techRoleBind:
		// binds roles to identities — a permission/identity manipulation

		return typeIdentity
	}
	switch {
	case strings.HasPrefix(tech, "CE_"):
		return vectorEscape
	case strings.HasPrefix(tech, "TOKEN_"):
		return vectorToken
	case strings.HasPrefix(tech, "EXPLOIT_HOST_"):
		return vectorHost
	case strings.HasPrefix(tech, "POD_"):
		return typePod
	case strings.HasPrefix(tech, "IDENTITY_"), strings.HasPrefix(tech, "PERMISSION_"):
		return typeIdentity
	case strings.HasPrefix(tech, "ENDPOINT_"):
		return typeEndpoint
	case strings.HasPrefix(tech, "VOLUME_"):
		return typeVolume
	default:
		return vectorOther
	}
}

// Count is a labelled magnitude used for the entity/technique/vector/namespace lists.
type Count struct {
	Name  string `json:"name"`
	Count int64  `json:"count"`
}

// ChainNode is one entity in a concrete attack chain (resource names are local-only).
type ChainNode struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Namespace string `json:"namespace"`
}

// ChainEdge is one technique hop in a concrete attack chain.
type ChainEdge struct {
	Tech   string `json:"tech"`
	Vector string `json:"vector"`
}

// Chain is a concrete critical attack path from a source to a critical asset.
// Count is the number of raw critical paths that collapse to this unique chain.
type Chain struct {
	Nodes   []ChainNode `json:"nodes"`
	Edges   []ChainEdge `json:"edges"`
	Hops    int         `json:"hops"`
	Vectors []string    `json:"vectors"`
	Count   int64       `json:"count"`
}

// ChokePoint is a vertex ranked by how many sampled critical paths traverse it —
// the "fix first" targets.
type ChokePoint struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Namespace string `json:"namespace"`
	Paths     int64  `json:"paths"`
}

// AttackCard is one entry in the Attack Reference view. Present/Count reflect this
// cluster; the rest is the bundled catalog metadata.
type AttackCard struct {
	Label   string `json:"label"`
	Name    string `json:"name"`
	Vector  string `json:"vector"`
	Source  string `json:"source"`
	Target  string `json:"target"`
	What    string `json:"what"`
	Why     string `json:"why"`
	Fix     string `json:"fix"`
	Present bool   `json:"present"`
	Count   int64  `json:"count"`
}

// Model is the full report payload rendered into the HTML and embedded as JSON for
// the client-side filtering.
type Model struct {
	Cluster          string       `json:"cluster"`
	RunID            string       `json:"runID"`
	GeneratedAt      string       `json:"generatedAt"`
	TotalVertices    int64        `json:"totalVertices"`
	CriticalPaths    int64        `json:"criticalPaths"`
	ContainerEscapes int64        `json:"containerEscapes"`
	NodeCount        int64        `json:"nodeCount"`
	Entities         []Count      `json:"entities"`
	Techniques       []Count      `json:"techniques"`
	Vectors          []Count      `json:"vectors"`
	Namespaces       []Count      `json:"namespaces"`
	ChokePoints      []ChokePoint `json:"chokePoints"`
	Chains           []Chain      `json:"chains"`
	Attacks          []AttackCard `json:"attacks"`
	MaxHops          int          `json:"maxHops"`
	EntityOrder      []string     `json:"entityOrder"`
	VectorOrder      []string     `json:"vectorOrder"`
}

// sortCountsDesc sorts by count descending, then name ascending for stable output.
func sortCountsDesc(c []Count) {
	sort.Slice(c, func(i, j int) bool {
		if c[i].Count != c[j].Count {
			return c[i].Count > c[j].Count
		}

		return c[i].Name < c[j].Name
	})
}

// sortAttackCards orders present attacks first (count desc), then absent, each group
// alphabetical by name.
func sortAttackCards(cards []AttackCard) {
	sort.Slice(cards, func(i, j int) bool {
		if cards[i].Present != cards[j].Present {
			return cards[i].Present
		}
		if cards[i].Present && cards[i].Count != cards[j].Count {
			return cards[i].Count > cards[j].Count
		}

		return cards[i].Name < cards[j].Name
	})
}

// orderCounts returns counts in a fixed categorical order, dropping zero entries.
func orderCounts(m map[string]int64, order []string) []Count {
	out := make([]Count, 0, len(order))
	for _, name := range order {
		if v, ok := m[name]; ok && v > 0 {
			out = append(out, Count{Name: name, Count: v})
		}
	}

	return out
}
