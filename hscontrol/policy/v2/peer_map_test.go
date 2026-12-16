package v2

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	"github.com/juanfont/headscale/hscontrol/policy/matcher"
	"github.com/juanfont/headscale/hscontrol/types"
	"github.com/stretchr/testify/require"
	"go4.org/netipx"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

// Frozen pairwise implementation is the semantic oracle for the indexed builder.
//
//nolint:gocyclo // Frozen upstream oracle deliberately retains the original branching.
func (pm *PolicyManager) buildPeerMapPairwiseReference(
	nodes views.Slice[types.NodeView],
) map[types.NodeID][]types.NodeID {
	if pm == nil {
		return nil
	}

	pm.mu.RLock()
	defer pm.mu.RUnlock()

	// Precompute each node's route ranges and exit-node status once; the
	// O(n^2) pair scans below would otherwise recompute them for every pair.
	type nodeRoutes struct {
		subnet, loneExit []netipx.IPRange
		isExit           bool
	}

	routeInfo := make(map[types.NodeID]nodeRoutes, nodes.Len())
	for _, n := range nodes.All() {
		routeInfo[n.ID()] = nodeRoutes{
			subnet: types.RouteRanges(n.SubnetRoutes()), isExit: n.IsExitNode(),
			loneExit: loneExitRanges(n),
		}
	}

	// If we have a global filter, use it for all nodes (normal case).
	// Via grants require the per-node path because the global filter
	// skips via grants (compileFilterRules: if len(grant.Via) > 0 { continue }).
	if !pm.needsPerNodeFilter {
		ret := make(map[types.NodeID][]types.NodeID, nodes.Len())

		// A matcher lets a reach b when a satisfies its source side and b
		// its destination side, exactly as [types.Node.CanAccess] tests
		// them, and each side depends on one node only. So evaluate both
		// sides once per node, as bitsets over pm.matchers, instead of
		// once per pair: a can reach b iff a's source set and b's
		// destination set intersect. That turns the O(n^2 * matchers)
		// scan into O(n * matchers) set lookups plus O(n^2) word ANDs.
		// Bit k of a set stands for pm.matchers[k]: it lives in word k/64
		// at position k%64, so 64 matchers fit in one uint64.
		words := (len(pm.matchers) + 63) / 64 //nolint:mnd
		ids := make([]types.NodeID, nodes.Len())
		srcOf := make([][]uint64, nodes.Len()) // nil: source of no matcher
		dstOf := make([][]uint64, nodes.Len()) // nil: destination of no matcher
		capSrc := make([]bool, nodes.Len())

		for i, n := range nodes.All() {
			ids[i] = n.ID()
			if !n.Valid() {
				continue
			}

			ips, ri := n.IPs(), routeInfo[n.ID()]

			for k := range pm.matchers {
				m := &pm.matchers[k]

				if matcherReachesSource(m, ips, ri.subnet) {
					if srcOf[i] == nil {
						srcOf[i] = make([]uint64, words)
					}

					srcOf[i][k/64] |= 1 << (k % 64) //nolint:mnd
					capSrc[i] = capSrc[i] || m.CapDestsIsTheInternet()
				}

				if matcherReachesDestination(m, ips, ri.subnet, ri.isExit) {
					if dstOf[i] == nil {
						dstOf[i] = make([]uint64, words)
					}

					dstOf[i][k/64] |= 1 << (k % 64) //nolint:mnd
				}
			}
		}

		canAccess := func(src, dst []uint64) bool {
			if src == nil || dst == nil {
				return false
			}

			for w := range src {
				if src[w]&dst[w] != 0 {
					return true
				}
			}

			return false
		}

		// Build the map of all peers according to the matchers.
		for i := range ids {
			for j := i + 1; j < len(ids); j++ {
				if ids[i] == ids[j] {
					continue
				}

				linked := canAccess(srcOf[i], dstOf[j]) || canAccess(srcOf[j], dstOf[i])
				if linked || sameUser(nodes.At(i), nodes.At(j)) {
					ret[ids[i]] = append(ret[ids[i]], ids[j])
					ret[ids[j]] = append(ret[ids[j]], ids[i])

					continue
				}

				if capSrc[j] && routeInfo[ids[i]].isExit {
					ret[ids[i]] = append(ret[ids[i]], ids[j])
				}

				if capSrc[i] && routeInfo[ids[j]].isExit {
					ret[ids[j]] = append(ret[ids[j]], ids[i])
				}
			}
		}

		return ret
	}

	// For autogroup:self or via grants, build per-node peer relationships
	ret := make(map[types.NodeID][]types.NodeID, nodes.Len())

	// Pre-compute per-node matchers using unreduced compiled rules
	// We need unreduced rules to determine peer relationships correctly.
	// Reduced rules only show destinations where the node is the target,
	// but peer relationships require the full bidirectional access rules.
	nodeMatchers := make(map[types.NodeID][]matcher.Match, nodes.Len())
	capSrc := make(map[types.NodeID]bool, nodes.Len())

	viaSrcs := make(map[types.NodeID][]matcher.Match)
	siblingSrcs := siblingSelfSources(
		pm.compiledGrants,
		nodes,
		pm.userNodeIdx,
		pm.ownerIdx,
	)

	for _, node := range nodes.All() {
		ms := pm.nodeMatchersLocked(node, noViaRules)
		nodeMatchers[node.ID()] = ms

		if srcs := viaSources(pm.compiledGrants, node); len(srcs) > 0 {
			viaSrcs[node.ID()] = srcs
		}

		capSrc[node.ID()] = slices.ContainsFunc(ms, func(m matcher.Match) bool {
			return m.CapDestsIsTheInternet() &&
				matcherReachesSource(&m, node.IPs(), routeInfo[node.ID()].subnet)
		})
	}

	// Check each node pair for peer relationships.
	// Start j at i+1 to avoid checking the same pair twice and creating duplicates.
	// We use symmetric visibility: if EITHER node can access the other, BOTH see
	// each other. This matches the global filter path behavior and ensures that
	// one-way access rules (e.g., admin -> tagged server) still allow both nodes
	// to see each other as peers, which is required for network connectivity.
	for i := range nodes.Len() {
		nodeI := nodes.At(i)
		matchersI, hasFilterI := nodeMatchers[nodeI.ID()]
		riI := routeInfo[nodeI.ID()]

		for j := i + 1; j < nodes.Len(); j++ {
			nodeJ := nodes.At(j)
			matchersJ, hasFilterJ := nodeMatchers[nodeJ.ID()]
			riJ := routeInfo[nodeJ.ID()]

			// Check all access directions for symmetric peer visibility.
			// For via grants, rules exist on the via-designated node
			// (e.g., router-a) with sources being the client (group-a).
			// We need to check BOTH:
			//   1. nodeI.CanAccess(matchersI, nodeJ) — can nodeI reach nodeJ?
			//   2. nodeJ.CanAccess(matchersI, nodeI) — can nodeJ reach nodeI
			//      using nodeI's matchers? (reverse direction: the matchers
			//      on the via node accept traffic FROM the source)
			// Same for matchersJ in both directions.
			canIAccessJ := hasFilterI &&
				nodeI.CanAccessWithRoutes(
					matchersI,
					nodeJ,
					riI.subnet,
					riJ.subnet,
					riJ.isExit,
				)
			canJAccessI := hasFilterJ &&
				nodeJ.CanAccessWithRoutes(
					matchersJ,
					nodeI,
					riJ.subnet,
					riI.subnet,
					riI.isExit,
				)
			canJReachI := hasFilterI &&
				nodeJ.CanAccessWithRoutes(
					matchersI,
					nodeI,
					riJ.subnet,
					riI.subnet,
					riI.isExit,
				)
			canIReachJ := hasFilterJ &&
				nodeI.CanAccessWithRoutes(
					matchersJ,
					nodeJ,
					riI.subnet,
					riJ.subnet,
					riJ.isExit,
				)

			linked := canIAccessJ || canJAccessI || canJReachI || canIReachJ ||
				isViaSource(viaSrcs[nodeI.ID()], nodeJ, riJ.subnet) ||
				isViaSource(viaSrcs[nodeJ.ID()], nodeI, riI.subnet)
			if linked || sameUser(nodeI, nodeJ) {
				ret[nodeI.ID()] = append(ret[nodeI.ID()], nodeJ.ID())
				ret[nodeJ.ID()] = append(ret[nodeJ.ID()], nodeI.ID())

				continue
			}

			if (capSrc[nodeJ.ID()] && riI.isExit) ||
				selfSourceOfSibling(siblingSrcs, nodeI, nodeJ) ||
				loneExitSource(viaSrcs[nodeI.ID()], riJ.loneExit) {
				ret[nodeI.ID()] = append(ret[nodeI.ID()], nodeJ.ID())
			}

			if (capSrc[nodeI.ID()] && riJ.isExit) ||
				selfSourceOfSibling(siblingSrcs, nodeJ, nodeI) ||
				loneExitSource(viaSrcs[nodeJ.ID()], riI.loneExit) {
				ret[nodeJ.ID()] = append(ret[nodeJ.ID()], nodeI.ID())
			}
		}
	}

	return ret
}

func TestIndexedPeerMapMatchesPairwise(t *testing.T) {
	policies := append(make([]string, 0, 7+len(benchPolicies)), []string{
		`{}`,
		`{"acls":[]}`,
		`{"acls":[{"action":"accept","src":["*"],"dst":["*:*"]}]}`,
		`{"acls":[{"action":"accept","src":["u1@","u2@"],"dst":["autogroup:self:*"]}]}`,
		`{"acls":[{"action":"accept","src":["10.0.0.0/8","fd00::/8"],"dst":["100.64.0.0/16:*","fd7a:115c:a1e0::/48:*"]}]}`,
		`{"tagOwners":{"tag:srv":["u1@"],"tag:router":["u1@"]},"acls":[{"action":"accept","src":["u1@"],"dst":["tag:srv:*","autogroup:self:*"]},{"action":"accept","src":["u2@"],"dst":["autogroup:internet:*"]}],"grants":[{"src":["u2@"],"dst":["10.0.0.0/8"],"via":["tag:router"],"ip":["*"]}]}`,
		`{"grants":[{"src":["*"],"dst":["100.64.0.0/16"],"app":{"example.com/cap": [{}]}}]}`,
	}...)
	for _, p := range benchPolicies {
		policies = append(policies, p.policy)
	}

	for seed := range 30 {
		//nolint:gosec // Deterministic randomness and bounded addresses in test fixtures.
		rng := rand.New(
			rand.NewPCG(uint64(seed), 42),
		)

		users, nodes := benchNodes(10 + rng.IntN(70))
		for i, node := range nodes {
			// Cover overlapping ranges, shared addresses, dual stack, approved versus
			// unapproved routes, and IPv4-only/IPv6-only exit nodes.
			//nolint:gosec // Deterministic randomness and bounded addresses in test fixtures.
			ip := netip.AddrFrom4(
				[4]byte{100, 64, 0, byte(rng.IntN(35))},
			)
			v6 := netip.MustParseAddr(fmt.Sprintf("fd7a:115c:a1e0::%x", i+1))
			node.IPv4, node.IPv6 = &ip, &v6

			if rng.IntN(3) == 0 {
				route := netip.MustParsePrefix(
					[]string{"10.0.0.0/8", "10.1.0.0/16", "fd00::/8", "0.0.0.0/0", "::/0"}[rng.IntN(5)],
				)
				node.Hostinfo = &tailcfg.Hostinfo{RoutableIPs: []netip.Prefix{route}}
				node.ApprovedRoutes = []netip.Prefix{route}
			}

			if rng.IntN(8) == 0 {
				node.IPv4 = nil
			}

			if rng.IntN(8) == 0 {
				node.ApprovedRoutes = nil
			}
		}

		for policyIndex, policy := range policies {
			t.Run(
				fmt.Sprintf("seed=%d/policy=%d", seed, policyIndex),
				func(t *testing.T) {
					pm, err := NewPolicyManager(
						[]byte(policy),
						users,
						nodes.ViewSlice(),
					)
					require.NoError(t, err)
					require.Equal(
						t,
						pm.buildPeerMapPairwiseReference(nodes.ViewSlice()),
						pm.BuildPeerMap(nodes.ViewSlice()),
					)

					for _, viewer := range nodes[:3] {
						shared, err := pm.MatchersForNode(viewer.View())
						require.NoError(t, err)

						original := pm.matchers
						if pm.needsPerNodeFilter {
							original = pm.nodeMatchersLocked(
								viewer.View(),
								compileViaForNode,
							)
						}

						for _, peer := range nodes {
							require.Equal(
								t,
								viewer.CanAccess(original, peer),
								viewer.CanAccess(shared, peer),
							)
							require.Equal(
								t,
								peer.CanAccess(original, viewer),
								peer.CanAccess(shared, viewer),
							)
						}
					}

					changed := slices.Clone(nodes)
					changed[2] = nodes[2].View().AsStruct()
					changed[2].Tags = nil
					changed[2].User, changed[2].UserID = &users[1], &users[1].ID
					changed[2].IPv4 = new(netip.MustParseAddr("100.64.254.254"))
					changed[2].Hostinfo = &tailcfg.Hostinfo{
						RoutableIPs: []netip.Prefix{
							netip.MustParsePrefix("10.2.0.0/16"),
						},
					}
					changed[2].ApprovedRoutes = []netip.Prefix{
						netip.MustParsePrefix("10.2.0.0/16"),
					}
					_, err = pm.SetNodes(changed.ViewSlice())
					require.NoError(t, err)
					require.Equal(
						t,
						pm.buildPeerMapPairwiseReference(changed.ViewSlice()),
						pm.BuildPeerMap(changed.ViewSlice()),
					)
					// A reload must not reuse stale memberships from the previous snapshot.
					_, err = pm.SetPolicy([]byte(`{"acls":[]}`))
					require.NoError(t, err)
					require.Equal(
						t,
						pm.buildPeerMapPairwiseReference(nodes.ViewSlice()),
						pm.BuildPeerMap(nodes.ViewSlice()),
					)
				},
			)
		}
	}
}

func BenchmarkIndexedPeerMapComparison(b *testing.B) {
	for _, pol := range benchPolicies {
		for _, count := range []int{1000, 10000} {
			users, nodes := benchNodes(count)
			pm, err := NewPolicyManager([]byte(pol.policy), users, nodes.ViewSlice())
			require.NoError(b, err)
			b.Run(fmt.Sprintf("%s/n=%d/indexed", pol.name, count), func(b *testing.B) {
				b.ReportAllocs()

				for b.Loop() {
					pm.BuildPeerMap(nodes.ViewSlice())
				}
			})

			if count == 1000 {
				b.Run(
					fmt.Sprintf("%s/n=%d/pairwise", pol.name, count),
					func(b *testing.B) {
						b.ReportAllocs()

						for b.Loop() {
							pm.buildPeerMapPairwiseReference(nodes.ViewSlice())
						}
					},
				)
			}
		}
	}
}

// segmentedPeerMapFixture models generic tagged endpoints, user-owned devices,
// segmented access, an administrator, and autogroup:self. No application-specific
// identity provider or database is needed.
func segmentedPeerMapFixture(
	endpointCount, userCount int,
) ([]types.User, types.Nodes, []byte) {
	const segments = 100

	users := make([]types.User, userCount)
	groups := make(map[string][]string)
	owners := make(map[string][]string)
	acls := append(make([]map[string]any, 0, 2+segments), []map[string]any{
		{
			"action": "accept",
			"src":    []string{"u1@"},
			"dst":    []string{"100.64.0.0/16:*"},
		},
		{
			"action": "accept",
			"src":    []string{"autogroup:member"},
			"dst":    []string{"autogroup:self:*"},
		},
	}...)

	for i := range users {
		users[i] = types.User{ID: uint(i + 1), Name: fmt.Sprintf("u%d", i+1)}
		group := fmt.Sprintf("group:segment-%d", i%segments)
		groups[group] = append(groups[group], users[i].Name+"@")
	}

	for i := range segments {
		tag := fmt.Sprintf("tag:segment-%d", i)
		owners[tag] = []string{"u1@"}
		acls = append(
			acls,
			map[string]any{
				"action": "accept",
				"src":    []string{fmt.Sprintf("group:segment-%d", i)},
				"dst":    []string{tag + ":80,443"},
			},
		)
	}

	nodes := make(types.Nodes, 0, endpointCount+2*userCount)
	for i := range endpointCount + 2*userCount {
		id := i + 1
		//nolint:gosec // Deterministic randomness and bounded addresses in test fixtures.
		ip := netip.AddrFrom4(
			[4]byte{100, 64, byte(id / 256), byte(id % 256)},
		)

		node := &types.Node{ID: types.NodeID(id), IPv4: &ip}
		if i < endpointCount {
			node.Tags = []string{fmt.Sprintf("tag:segment-%d", i%segments)}
		} else {
			user := &users[(i-endpointCount)/2]
			node.UserID, node.User = &user.ID, user
			personalID := i - endpointCount + 1
			//nolint:gosec // Deterministic randomness and bounded addresses in test fixtures.
			ip = netip.AddrFrom4(
				[4]byte{100, 65, byte(personalID / 256), byte(personalID % 256)},
			)
		}

		nodes = append(nodes, node)
	}

	policy, err := json.Marshal(
		map[string]any{"groups": groups, "tagOwners": owners, "acls": acls},
	)
	if err != nil {
		panic(err)
	}

	return users, nodes, policy
}

func BenchmarkPeerMapScale(b *testing.B) {
	for _, size := range []struct{ endpoints, users int }{{1000, 100}, {10000, 1000}, {10000, 2000}, {20000, 2000}} {
		users, nodes, policy := segmentedPeerMapFixture(size.endpoints, size.users)
		pm, err := NewPolicyManager(policy, users, nodes.ViewSlice())
		require.NoError(b, err)
		b.Run(
			fmt.Sprintf("endpoints=%d/users=%d/indexed", size.endpoints, size.users),
			func(b *testing.B) {
				b.ReportAllocs()

				for b.Loop() {
					pm.BuildPeerMap(nodes.ViewSlice())
				}
			},
		)

		if size.endpoints == 1000 {
			b.Run("endpoints=1000/users=100/pairwise", func(b *testing.B) {
				b.ReportAllocs()

				for b.Loop() {
					pm.buildPeerMapPairwiseReference(nodes.ViewSlice())
				}
			})
		}
	}
}

func TestSegmentedPeerMapMatchesPairwise(t *testing.T) {
	users, nodes, policy := segmentedPeerMapFixture(300, 100)
	pm, err := NewPolicyManager(policy, users, nodes.ViewSlice())
	require.NoError(t, err)
	require.Equal(
		t,
		pm.buildPeerMapPairwiseReference(nodes.ViewSlice()),
		pm.BuildPeerMap(nodes.ViewSlice()),
	)
}
