package v2

import (
	"math/bits"
	"net/netip"
	"slices"
	"sort"

	"github.com/juanfont/headscale/hscontrol/policy/matcher"
	"github.com/juanfont/headscale/hscontrol/types"
	"tailscale.com/types/views"
)

// peerAddressIndex is private to one snapshot build. It indexes both address
// families, retains duplicate addresses, and separately checks subnet routers.
// A router matches overlapping approved routes, not only its own addresses.
type peerAddress struct {
	ip   netip.Addr
	node int
}

type peerAddressIndex struct {
	nodes     views.Slice[types.NodeView]
	addresses []peerAddress
	routes    [][]netip.Prefix
	routers   []int
	exits     []int
	marks     []uint64
	epoch     uint64
}

func newPeerAddressIndex(nodes views.Slice[types.NodeView]) *peerAddressIndex {
	idx := &peerAddressIndex{
		nodes:  nodes,
		routes: make([][]netip.Prefix, nodes.Len()),
		marks:  make([]uint64, nodes.Len()),
	}
	for i, node := range nodes.All() {
		for _, ip := range node.IPs() {
			idx.addresses = append(idx.addresses, peerAddress{ip: ip, node: i})
		}

		idx.routes[i] = node.SubnetRoutes()
		if len(idx.routes[i]) > 0 {
			idx.routers = append(idx.routers, i)
		}

		if node.IsExitNode() {
			idx.exits = append(idx.exits, i)
		}
	}

	slices.SortFunc(
		idx.addresses,
		func(a, b peerAddress) int { return a.ip.Compare(b.ip) },
	)

	return idx
}

// matchingNodes implements one side of Node.canAccess: address membership OR
// subnet overlap, plus the destination-only exit-node/internet special case.
func (idx *peerAddressIndex) matchingNodes(m *matcher.Match, source bool) []int {
	idx.epoch++

	var matched []int

	add := func(i int) {
		if idx.marks[i] != idx.epoch {
			idx.marks[i] = idx.epoch
			matched = append(matched, i)
		}
	}

	ranges := m.DestinationRanges()
	if source {
		ranges = m.SourceRanges()
	}

	for _, r := range ranges {
		start := sort.Search(len(idx.addresses), func(i int) bool {
			return idx.addresses[i].ip.Compare(r.From()) >= 0
		})
		for i := start; i < len(idx.addresses) && idx.addresses[i].ip.Compare(r.To()) <= 0; i++ {
			add(idx.addresses[i].node)
		}
	}

	for _, i := range idx.routers {
		if (source && m.SrcsOverlapsPrefixes(idx.routes[i]...)) ||
			(!source && m.DestsOverlapsPrefixes(idx.routes[i]...)) {
			add(i)
		}
	}

	if !source && len(idx.exits) > 0 && m.DestsIsTheInternet() {
		for _, i := range idx.exits {
			add(i)
		}
	}

	return matched
}

type peerMembership struct {
	sources      []int
	destinations []int
}

// buildIndexedPeerMapLocked retains the upstream visibility rules while
// resolving each match's endpoints through an address index.
//
//nolint:gocyclo // Keep the ordered global, self, via and directed visibility passes together.
func (pm *PolicyManager) buildIndexedPeerMapLocked(
	nodes views.Slice[types.NodeView],
) map[types.NodeID][]types.NodeID {
	idx := newPeerAddressIndex(nodes)
	adjacent := make([][]uint64, nodes.Len())
	words := (nodes.Len() + 63) / 64
	addDirected := func(i, j int) {
		if nodes.At(i).ID() == nodes.At(j).ID() {
			return
		}

		if adjacent[i] == nil {
			adjacent[i] = make([]uint64, words)
		}

		adjacent[i][j/64] |= uint64(1) << (j % 64)
	}
	add := func(i, j int) { addDirected(i, j); addDirected(j, i) }
	capSrc := make([]bool, nodes.Len())

	for i := range pm.matchers {
		m := &pm.matchers[i]
		sources := idx.matchingNodes(m, true)

		destinations := idx.matchingNodes(m, false)
		for _, src := range sources {
			capSrc[src] = capSrc[src] || m.CapDestsIsTheInternet()
			for _, dst := range destinations {
				add(src, dst)
			}
		}
	}

	byID := make(map[types.NodeID][]int, nodes.Len())
	users := make(map[types.UserID][]int)

	for i, n := range nodes.All() {
		byID[n.ID()] = append(byID[n.ID()], i)
		if !n.IsTagged() && n.UserID().Valid() {
			uid := n.UserID().Get()
			users[types.UserID(uid)] = append(users[types.UserID(uid)], i)
		}
	}

	for _, owned := range users {
		for _, i := range owned {
			for _, j := range owned {
				add(i, j)
			}
		}
	}

	if pm.needsPerNodeFilter {
		selfCache := make(map[uint][]peerMembership)

		siblings := siblingSelfSources(
			pm.compiledGrants,
			nodes,
			pm.userNodeIdx,
			pm.ownerIdx,
		)
		for owner, node := range nodes.All() {
			if nodeHasUserIdentity(node) {
				uid := node.User().ID()

				members, ok := selfCache[uid]
				if !ok {
					for _, m := range nodeOnlyMatchers(pm.compiledGrants, node, pm.userNodeIdx, noViaRules) {
						members = append(
							members,
							peerMembership{
								sources:      idx.matchingNodes(&m, true),
								destinations: idx.matchingNodes(&m, false),
							},
						)
					}

					selfCache[uid] = members
				}

				for _, m := range members {
					if slices.Contains(m.sources, owner) {
						for _, dst := range m.destinations {
							add(owner, dst)
						}
					}

					if slices.Contains(m.destinations, owner) {
						for _, src := range m.sources {
							add(owner, src)
						}
					}
				}

				for peer := range siblings[uid] {
					for _, j := range byID[peer] {
						addDirected(owner, j)
					}
				}
			}

			via := viaSources(pm.compiledGrants, node)
			for i := range via {
				for _, src := range idx.matchingNodes(&via[i], true) {
					add(owner, src)
				}
			}

			for _, j := range idx.exits {
				if loneExitSource(via, loneExitRanges(nodes.At(j))) {
					addDirected(owner, j)
				}
			}
		}
	}

	for src, capable := range capSrc {
		if capable {
			for _, exit := range idx.exits {
				addDirected(exit, src)
			}
		}
	}

	ret := make(map[types.NodeID][]types.NodeID, nodes.Len())

	for i, row := range adjacent {
		for wordIndex, word := range row {
			for word != 0 {
				j := wordIndex*64 + bits.TrailingZeros64(word)
				ret[nodes.At(i).ID()] = append(ret[nodes.At(i).ID()], nodes.At(j).ID())
				word &= word - 1
			}
		}
	}

	return ret
}
