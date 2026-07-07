package report

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

const (
	// Bounds keep the report fast and the embedded JSON small on large clusters.
	sourceContainerLimit = 50
	criticalPathLimit    = 200

	// Choke-point ranking samples a wider path set than the chains table.
	chokeSourceLimit = 100
	chokePathLimit   = 1000
	chokePointLimit  = 20
)

// buildModel runs the full query set against the graph and assembles the report model.
func buildModel(ctx context.Context, c *gremlinClient, cluster string) (*Model, error) {
	m := &Model{
		EntityOrder: EntityTypeOrder,
		VectorOrder: VectorOrder,
		Cluster:     cluster,
	}

	total, err := c.scalarInt(ctx, "g.V().count()")
	if err != nil {
		return nil, fmt.Errorf("total vertices: %w", err)
	}
	m.TotalVertices = total

	crit, err := c.scalarInt(ctx, "kh.V().hasCriticalPath().count()")
	if err != nil {
		return nil, fmt.Errorf("critical path count: %w", err)
	}
	m.CriticalPaths = crit

	if m.Cluster == "" {
		m.Cluster = c.scalarStr(ctx, "g.V().limit(1).values('cluster')")
	}
	m.RunID = c.scalarStr(ctx, "g.V().limit(1).values('runID')")

	entityCounts, err := c.groupCount(ctx, "g.V().groupCount().by(label)")
	if err != nil {
		return nil, fmt.Errorf("entity counts: %w", err)
	}
	m.Entities = orderCounts(entityCounts, EntityTypeOrder)
	m.NodeCount = entityCounts[typeNode]

	techCounts, err := c.groupCount(ctx, "g.E().groupCount().by(label)")
	if err != nil {
		return nil, fmt.Errorf("technique counts: %w", err)
	}
	m.Techniques, m.Vectors, m.ContainerEscapes = summarizeTechniques(techCounts)

	nsCounts, err := c.groupCount(ctx, "kh.V().hasCriticalPath().groupCount().by(coalesce(values('namespace'),constant('-')))")
	if err != nil {
		return nil, fmt.Errorf("namespace counts: %w", err)
	}
	m.Namespaces = countsFromMap(nsCounts)
	relabelClusterScoped(m.Namespaces)
	sortCountsDesc(m.Namespaces)

	choke, err := c.chokePoints(ctx)
	if err != nil {
		return nil, fmt.Errorf("choke points: %w", err)
	}
	m.ChokePoints = choke

	chains, maxHops, err := c.chains(ctx)
	if err != nil {
		return nil, fmt.Errorf("attack chains: %w", err)
	}
	m.Chains = chains
	m.MaxHops = maxHops

	m.Attacks = buildAttackCards(techCounts)

	return m, nil
}

// relabelClusterScoped renames the empty / "-" namespace bucket so cluster-scoped
// resources render with a clear label instead of a blank row.
func relabelClusterScoped(counts []Count) {
	for i := range counts {
		if counts[i].Name == "" || counts[i].Name == "-" {
			counts[i].Name = "(cluster-scoped)"
		}
	}
}

func (c *gremlinClient) scalarInt(ctx context.Context, query string) (int64, error) {
	rows, err := c.submit(ctx, query)
	if err != nil {
		return 0, err
	}
	if len(rows) == 0 {
		return 0, nil
	}

	return asInt64(rows[0]), nil
}

func (c *gremlinClient) scalarStr(ctx context.Context, query string) string {
	rows, err := c.submit(ctx, query)
	if err != nil || len(rows) == 0 {
		return ""
	}

	return asString(rows[0])
}

// groupCount runs a groupCount()-style query and returns the resulting name->count map.
func (c *gremlinClient) groupCount(ctx context.Context, query string) (map[string]int64, error) {
	rows, err := c.submit(ctx, query)
	if err != nil {
		return nil, err
	}
	out := make(map[string]int64)
	for _, row := range rows {
		mm, ok := row.(map[string]interface{})
		if !ok {
			continue
		}
		for k, v := range mm {
			out[k] = asInt64(v)
		}
	}

	return out, nil
}

// summarizeTechniques turns raw technique counts into a sorted technique list, a
// vector rollup, and the container-escape total.
func summarizeTechniques(tech map[string]int64) ([]Count, []Count, int64) {
	techniques := countsFromMap(tech)
	sortCountsDesc(techniques)

	var escapes int64
	vecMap := make(map[string]int64)
	for name, count := range tech {
		vector := vectorForTechnique(name)
		vecMap[vector] += count
		if vector == vectorEscape {
			escapes += count
		}
	}
	vectors := orderCounts(vecMap, VectorOrder)
	sortCountsDesc(vectors)

	return techniques, vectors, escapes
}

// chokePoints ranks vertices by how many sampled critical paths traverse them — the
// highest-leverage "fix first" targets. The frequency aggregation runs server-side.
func (c *gremlinClient) chokePoints(ctx context.Context) ([]ChokePoint, error) {
	query := fmt.Sprintf(
		"kh.V().hasLabel('Container').hasCriticalPath().limit(%d).criticalPaths().limit(%d)."+
			"unfold().hasLabel('Container','Pod','PermissionSet','Identity','Node','Endpoint','Volume')."+
			"groupCount().by(id()).unfold().order().by(values,desc).limit(%d).project('id','n').by(keys).by(values)",
		chokeSourceLimit, chokePathLimit, chokePointLimit)
	rows, err := c.submit(ctx, query)
	if err != nil {
		return nil, err
	}

	ids := make([]int64, 0, len(rows))
	counts := make(map[int64]int64, len(rows))
	for _, row := range rows {
		mm, ok := row.(map[string]interface{})
		if !ok {
			continue
		}
		id := asInt64(mm["id"])
		ids = append(ids, id)
		counts[id] = asInt64(mm["n"])
	}

	nodes, err := c.resolveNodes(ctx, ids)
	if err != nil {
		return nil, err
	}

	out := make([]ChokePoint, 0, len(ids))
	for _, id := range ids {
		n := nodes[id]
		out = append(out, ChokePoint{
			Name:      n.name,
			Type:      n.typ,
			Namespace: clusterScoped(n.ns),
			Paths:     counts[id],
		})
	}

	return out, nil
}

// chains fetches concrete critical attack paths, resolves resource names, and dedupes
// near-identical paths (criticalPaths emits many) into unique chains with a count.
func (c *gremlinClient) chains(ctx context.Context) ([]Chain, int, error) {
	query := fmt.Sprintf(
		"kh.V().hasLabel('Container').hasCriticalPath().limit(%d).criticalPaths().limit(%d)",
		sourceContainerLimit, criticalPathLimit)
	rows, err := c.submit(ctx, query)
	if err != nil {
		return nil, 0, err
	}

	paths := make([]gsonPath, 0, len(rows))
	idSet := make([]int64, 0)
	seen := make(map[int64]struct{})
	for _, row := range rows {
		p, ok := row.(gsonPath)
		if !ok {
			continue
		}
		paths = append(paths, p)
		for _, obj := range p.objects {
			if v, ok := obj.(gsonVertex); ok {
				if _, dup := seen[v.ID]; !dup {
					seen[v.ID] = struct{}{}
					idSet = append(idSet, v.ID)
				}
			}
		}
	}

	nodes, err := c.resolveNodes(ctx, idSet)
	if err != nil {
		return nil, 0, err
	}

	// Dedupe by the resolved name+technique sequence, counting collapsed duplicates.
	index := make(map[string]int)
	chains := make([]Chain, 0)
	maxHops := 0
	for _, p := range paths {
		chain := chainFromPath(p, nodes)
		if len(chain.Nodes) == 0 {
			continue
		}
		key := chainKey(chain)
		if i, ok := index[key]; ok {
			chains[i].Count++

			continue
		}
		chain.Count = 1
		index[key] = len(chains)
		chains = append(chains, chain)
		if chain.Hops > maxHops {
			maxHops = chain.Hops
		}
	}
	sort.Slice(chains, func(i, j int) bool {
		if chains[i].Count != chains[j].Count {
			return chains[i].Count > chains[j].Count
		}

		return chains[i].Hops < chains[j].Hops
	})

	return chains, maxHops, nil
}

type nodeInfo struct {
	name string
	ns   string
	typ  string
}

// resolveNodes batch-resolves vertex ids to their name/namespace/type in one query.
func (c *gremlinClient) resolveNodes(ctx context.Context, ids []int64) (map[int64]nodeInfo, error) {
	out := make(map[int64]nodeInfo, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	strIDs := make([]string, 0, len(ids))
	for _, id := range ids {
		strIDs = append(strIDs, strconv.FormatInt(id, 10))
	}
	query := fmt.Sprintf(
		"g.V(%s).project('id','name','type','ns').by(id()).by(coalesce(values('name'),constant(''))).by(label()).by(coalesce(values('namespace'),constant('')))",
		strings.Join(strIDs, ","))
	rows, err := c.submit(ctx, query)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		mm, ok := row.(map[string]interface{})
		if !ok {
			continue
		}
		out[asInt64(mm["id"])] = nodeInfo{name: asString(mm["name"]), ns: asString(mm["ns"]), typ: asString(mm["type"])}
	}

	return out, nil
}

// chainFromPath converts one GraphSON path into a Chain, filling resource names and
// deriving the hop count and the set of vectors used.
func chainFromPath(p gsonPath, nodes map[int64]nodeInfo) Chain {
	chain := Chain{}
	vectorSet := make(map[string]struct{})
	for _, obj := range p.objects {
		switch e := obj.(type) {
		case gsonVertex:
			n := nodes[e.ID]
			chain.Nodes = append(chain.Nodes, ChainNode{Name: n.name, Type: e.Label, Namespace: n.ns})
		case gsonEdge:
			vector := vectorForTechnique(e.Label)
			chain.Edges = append(chain.Edges, ChainEdge{Tech: e.Label, Vector: vector})
			vectorSet[vector] = struct{}{}
		}
	}
	chain.Hops = len(chain.Edges)
	chain.Vectors = orderedVectors(vectorSet)

	return chain
}

// chainKey identifies a unique chain by its node-name and technique sequence.
func chainKey(c Chain) string {
	var b strings.Builder
	for _, n := range c.Nodes {
		b.WriteString(n.Type)
		b.WriteByte(':')
		b.WriteString(n.Name)
		b.WriteByte('>')
	}
	b.WriteByte('|')
	for _, e := range c.Edges {
		b.WriteString(e.Tech)
		b.WriteByte('>')
	}

	return b.String()
}

// clusterScoped labels the empty / "-" namespace as cluster-scoped.
func clusterScoped(ns string) string {
	if ns == "" || ns == "-" {
		return "(cluster-scoped)"
	}

	return ns
}

// orderedVectors returns the vectors present in fixed categorical order.
func orderedVectors(set map[string]struct{}) []string {
	out := make([]string, 0, len(set))
	for _, v := range VectorOrder {
		if _, ok := set[v]; ok {
			out = append(out, v)
		}
	}

	return out
}

func countsFromMap(m map[string]int64) []Count {
	out := make([]Count, 0, len(m))
	for name, count := range m {
		out = append(out, Count{Name: name, Count: count})
	}

	return out
}
