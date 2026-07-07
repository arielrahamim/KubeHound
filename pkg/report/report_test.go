package report

import (
	"testing"

	"github.com/DataDog/KubeHound/pkg/kubehound/graph/edge"
	"github.com/stretchr/testify/assert"
)

func TestVectorForTechnique(t *testing.T) {
	t.Parallel()
	cases := map[string]string{
		techCePrivMount:         vectorEscape,
		techCeNsenter:           vectorEscape,
		techTokenSteal:          vectorToken,
		"EXPLOIT_HOST_TRAVERSE": vectorHost,
		"POD_EXEC":              typePod,
		"IDENTITY_ASSUME":       typeIdentity,
		"PERMISSION_DISCOVER":   typeIdentity,
		"ENDPOINT_EXPLOIT":      typeEndpoint,
		techVolumeAccess:        typeVolume,
		techContainerAttach:     typePod,
		techSharePSNamespace:    typePod,
		techRoleBind:            typeIdentity,
		"SOMETHING_ELSE":        vectorOther,
	}
	for tech, want := range cases {
		assert.Equalf(t, want, vectorForTechnique(tech), "technique %s", tech)
	}
}

func TestSummarizeTechniques(t *testing.T) {
	t.Parallel()
	tech := map[string]int64{
		techCePrivMount:  52,
		techCeNsenter:    10,
		techTokenSteal:   210,
		techVolumeAccess: 658,
	}
	techniques, vectors, escapes := summarizeTechniques(tech)

	assert.Equal(t, int64(62), escapes, "escapes = CE_PRIV_MOUNT + CE_NSENTER")
	assert.Len(t, techniques, 4)
	assert.Equal(t, techVolumeAccess, techniques[0].Name)

	vecMap := map[string]int64{}
	for _, v := range vectors {
		vecMap[v.Name] = v.Count
	}
	assert.Equal(t, int64(62), vecMap[vectorEscape])
	assert.Equal(t, int64(210), vecMap[vectorToken])
	assert.Equal(t, int64(658), vecMap[typeVolume])
}

func TestUnmarshalResultGroupCount(t *testing.T) {
	t.Parallel()
	body := []byte(`{"status":{"code":200},"result":{"data":{"@type":"g:List","@value":[{"@type":"g:Map","@value":["Container",{"@type":"g:Int64","@value":497},"Node",{"@type":"g:Int64","@value":7}]}]}}}`)
	rows, err := unmarshalResult(body)
	assert.NoError(t, err)
	assert.Len(t, rows, 1)
	m, ok := rows[0].(map[string]interface{})
	assert.True(t, ok)
	assert.Equal(t, int64(497), asInt64(m[typeContainer]))
	assert.Equal(t, int64(7), asInt64(m[typeNode]))
}

func TestUnmarshalResultPath(t *testing.T) {
	t.Parallel()
	body := []byte(`{"status":{"code":200},"result":{"data":{"@type":"g:List","@value":[
		{"@type":"g:Path","@value":{"labels":{"@type":"g:List","@value":[]},"objects":{"@type":"g:List","@value":[
			{"@type":"g:Vertex","@value":{"id":{"@type":"g:Int64","@value":1},"label":"Container"}},
			{"@type":"g:Edge","@value":{"id":{"@type":"g:Int64","@value":9},"label":"TOKEN_STEAL","inV":{"@type":"g:Int64","@value":2},"inVLabel":"PermissionSet","outV":{"@type":"g:Int64","@value":1},"outVLabel":"Container"}},
			{"@type":"g:Vertex","@value":{"id":{"@type":"g:Int64","@value":2},"label":"PermissionSet"}}
		]}}}
	]}}}`)
	rows, err := unmarshalResult(body)
	assert.NoError(t, err)
	assert.Len(t, rows, 1)

	p, ok := rows[0].(gsonPath)
	assert.True(t, ok)
	assert.Len(t, p.objects, 3)

	chain := chainFromPath(p, map[int64]nodeInfo{
		1: {name: "web", ns: "prod", typ: typeContainer},
		2: {name: "sa-web", ns: "prod", typ: typePermissionSet},
	})
	assert.Equal(t, 1, chain.Hops)
	assert.Len(t, chain.Nodes, 2)
	assert.Equal(t, "web", chain.Nodes[0].Name)
	assert.Equal(t, typeContainer, chain.Nodes[0].Type)
	assert.Equal(t, techTokenSteal, chain.Edges[0].Tech)
	assert.Equal(t, []string{vectorToken}, chain.Vectors)
}

func TestNewGremlinClientURLDerivation(t *testing.T) {
	t.Parallel()
	c, err := newGremlinClient("ws://localhost:8182/gremlin", 0)
	assert.NoError(t, err)
	assert.Equal(t, "http://localhost:8182", c.endpoint)

	c, err = newGremlinClient("wss://graph.example.com:8182/gremlin", 0)
	assert.NoError(t, err)
	assert.Equal(t, "https://graph.example.com:8182", c.endpoint)
}

func TestChainKeyDedup(t *testing.T) {
	t.Parallel()
	base := Chain{
		Nodes: []ChainNode{{Name: "a", Type: typeContainer}, {Name: "b", Type: typeNode}},
		Edges: []ChainEdge{{Tech: techCeNsenter}},
	}
	same := Chain{
		Nodes: []ChainNode{{Name: "a", Type: typeContainer}, {Name: "b", Type: typeNode}},
		Edges: []ChainEdge{{Tech: techCeNsenter}},
	}
	diff := Chain{
		Nodes: []ChainNode{{Name: "a", Type: typeContainer}, {Name: "c", Type: typeNode}},
		Edges: []ChainEdge{{Tech: techCeNsenter}},
	}
	assert.Equal(t, chainKey(base), chainKey(same))
	assert.NotEqual(t, chainKey(base), chainKey(diff))
}

func TestClusterScoped(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "(cluster-scoped)", clusterScoped(""))
	assert.Equal(t, "(cluster-scoped)", clusterScoped("-"))
	assert.Equal(t, "kube-system", clusterScoped("kube-system"))
}

func TestBuildAttackCards(t *testing.T) {
	t.Parallel()
	cards := buildAttackCards(map[string]int64{techTokenSteal: 210})
	assert.Equal(t, len(AttackCatalog), len(cards))

	byLabel := map[string]AttackCard{}
	for _, c := range cards {
		byLabel[c.Label] = c
	}
	ts := byLabel[techTokenSteal]
	assert.True(t, ts.Present)
	assert.Equal(t, int64(210), ts.Count)
	assert.Equal(t, vectorToken, ts.Vector)
	assert.NotEmpty(t, ts.What)
	assert.NotEmpty(t, ts.Fix)

	assert.False(t, byLabel["CE_SYS_PTRACE"].Present)
	// present attacks sort first
	assert.True(t, cards[0].Present)
}

// TestAttackCatalogComplete asserts every attack (edge) registered in KubeHound has a
// reference-catalog entry, so the Attack Reference view can never silently omit one.
func TestAttackCatalogComplete(t *testing.T) {
	t.Parallel()
	reg := edge.Registered()
	labels := map[string]struct{}{}
	for _, b := range reg.Mutating() {
		labels[b.Label()] = struct{}{}
	}
	for _, b := range reg.Simple() {
		labels[b.Label()] = struct{}{}
	}
	for _, b := range reg.Dependent() {
		labels[b.Label()] = struct{}{}
	}

	assert.GreaterOrEqualf(t, len(labels), 20, "expected the full edge set registered, got %d", len(labels))
	for label := range labels {
		_, ok := AttackCatalog[label]
		assert.Truef(t, ok, "AttackCatalog missing entry for registered edge label %q", label)
	}
}
