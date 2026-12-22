using System;

namespace CSharpAgent
{
    /// <summary>What one process remembers about one listener between its dials.</summary>
    internal sealed class DialMemory
    {
        /// <summary>An edge address carried a completed upgrade.</summary>
        internal bool HasGoodEdge;
        /// <summary>That address.</summary>
        internal IPAddress GoodEdge;
        /// <summary>Every edge ANSWERED this listener without an upgrade: later dials skip
        /// the edges.</summary>
        internal bool EdgesRefused;
    }

    /// <summary>What one dial did.</summary>
    internal sealed class DialTrace
    {
        /// <summary>Edge addresses tried, the remembered one included.</summary>
        internal int EdgeAttempts;
        /// <summary>Edge attempts that got a complete answer which was not an upgrade.</summary>
        internal int EdgeAnswers;
        /// <summary>The resolver was asked.</summary>
        internal bool Resolved;
    }

    /// <summary>One attempt to reach the listener through one address. Returns
    /// <see cref="NetError.Ok"/> when the channel is connected, <see cref="NetError.Refused"/>
    /// when the address gave a COMPLETE answer that was not the upgrade (so the address does
    /// not serve the name), and any other code when the attempt fell short of an answer (the
    /// network may simply not be up yet).</summary>
    internal delegate NetError DialAddressFn(string host, IPAddress address, bool isEdge);

    /// <summary>The address of a name, or false when it cannot be resolved.</summary>
    internal delegate bool ResolveFn(string host, out IPAddress address);

    /// <summary>
    /// How a listener NAME becomes a connection. Resolving a name needs a resolver the agent
    /// can reach, which is exactly what some networks take away, so the agent does not depend
    /// on one for the listeners it is built for:
    ///
    ///  1. The baked edge addresses come first. A content network's edge serves every hostname
    ///     that network fronts, whichever of its addresses is dialled, because the hostname
    ///     travels in the request itself. The agent socket-connects to each address and sends
    ///     its request with the listener's hostname; an edge that does not serve the name
    ///     answers with an error or drops the handshake, which means "next address".
    ///  2. Only after every address failed does the resolver run (DNS over HTTPS), and the
    ///     resolved address is dialled as before.
    ///
    /// A listener that is not fronted by that network therefore costs a few quick refusals; a
    /// listener that is fronted needs no resolver at all. An address literal or a loopback name
    /// takes neither path (the caller dials those directly).
    ///
    /// What the process remembers between dials: an edge address that carried a connection is
    /// the first address of the next dial, and a name every edge ANSWERED without an upgrade
    /// skips the edges from then on. A failed attempt is not an answer (the network may not be
    /// up yet) and leaves the edges in every later dial.
    ///
    /// ONE pass per dial: the sequence below runs once under one clock. A dial that fails
    /// every step is over when the sequence returns; nothing here repeats it.
    ///
    /// The sequence is one method over two callables, so it is the same code in the agent
    /// (real transports) and in its tests (recording stand-ins).
    /// </summary>
    internal static class DialPlan
    {
        /// <summary>One clock for a whole dial: the edges, the resolver, the final connect.</summary>
        internal const int DialBudgetMs = 90000;
        /// <summary>TCP connect to one edge address.</summary>
        internal const int EdgeConnectMs = 3000;
        /// <summary>Handshake and upgrade answer on one edge address.</summary>
        internal const int EdgeReadMs = 10000;
        /// <summary>TCP connect to the resolved address.</summary>
        internal const int ResolvedConnectMs = 5000;
        /// <summary>Handshake and upgrade answer on the resolved address.</summary>
        internal const int ResolvedHandshakeMs = 15000;
        /// <summary>TCP connect to one resolver server.</summary>
        internal const int DnsConnectMs = 5000;
        /// <summary>Handshake and answer on one resolver server.</summary>
        internal const int DnsReadMs = 10000;

        /// <summary>A monotonic deadline every wait of one dial is cut to.</summary>
        internal sealed class Budget
        {
            private readonly int _end;

            private Budget(int end)
            {
                _end = end;
            }

            internal static Budget FromNow(int timeoutMs)
            {
                return new Budget(unchecked(Environment.TickCount + timeoutMs));
            }

            /// <summary>Milliseconds left, 0 once the clock ran out.</summary>
            internal int RemainingMs()
            {
                int left = unchecked(_end - Environment.TickCount);
                return left < 0 ? 0 : left;
            }

            internal bool Expired()
            {
                return RemainingMs() == 0;
            }

            /// <summary>The wait to use: the wish, never more than the budget leaves.</summary>
            internal int Bound(int wishMs)
            {
                int left = RemainingMs();
                return left < wishMs ? left : wishMs;
            }
        }

        /// <summary>The wait to use under an optional budget: the wish itself without one.</summary>
        internal static int Bound(int wishMs, Budget budget)
        {
            return budget == null ? wishMs : budget.Bound(wishMs);
        }

        /// <summary>The baked edge addresses, in dial order: Cloudflare anycast, one from each
        /// of five ranges so that a block aimed at one range leaves the others. Each edge serves
        /// every hostname Cloudflare fronts. The dial_plan.h of the PIC agent is the one source
        /// of this list; the PowerShell agent carries the same copy. They are written here as
        /// they read: the PIC agent stores them as network-order integers, and this agent's
        /// <see cref="IPAddress"/> takes the numeric address (first octet first), so a constant
        /// copied from it would name another machine.</summary>
        internal const int EdgeAddressCount = 5;

        private static readonly string[] EdgeAddressText =
        {
            "172.66.147.243", "104.16.6.189", "162.159.137.1", "188.114.96.1", "108.162.192.1"
        };

        internal static IPAddress[] GetEdgeAddresses()
        {
            IPAddress[] edges = new IPAddress[EdgeAddressText.Length];
            for (int i = 0; i < EdgeAddressText.Length; i++)
                edges[i] = IPAddress.FromString(EdgeAddressText[i]);
            return edges;
        }

        /// <summary>"localhost" and any name ending ".localhost", any letter case: these never
        /// leave the machine, so no edge is tried for them.</summary>
        internal static bool IsLocalHostName(string host)
        {
            if (host == null) return false;
            return string.Equals(host, "localhost", StringComparison.OrdinalIgnoreCase)
                || host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase);
        }

        /// <summary>Dials a listener by name: the edge addresses first, the resolver after.
        /// Returns the connected result of the first address that accepted, else an error:
        /// <see cref="NetError.Timeout"/> when the clock ran out, the resolver's
        /// <see cref="NetError.ResolveFailed"/> when it failed, otherwise the last dial's
        /// failure.</summary>
        /// <param name="host">Listener hostname (not an address literal: the caller dials those
        /// directly).</param>
        /// <param name="edges">Edge addresses to try, in order.</param>
        /// <param name="memory">What this process remembers (optional).</param>
        /// <param name="budget">The dial's clock (optional).</param>
        /// <param name="trace">Filled with what the dial did (optional; without it nothing is
        /// remembered as refused, since only its answers can tell a refusal from a
        /// failure).</param>
        /// <param name="dialAddress">Dials one address; its <paramref name="isEdge"/> argument
        /// tells which waits apply.</param>
        /// <param name="resolve">The resolver.</param>
        /// <remarks>Order of attempts: the remembered edge, when an earlier dial of this process
        /// was accepted by one; every edge address in order (unless the memory says they all
        /// answered this listener without an upgrade before); the resolver, then the resolved
        /// address. The edges are left out of later dials only when every one of them ANSWERED,
        /// and none of the answers was an upgrade. A clock that runs out ends the dial at once,
        /// between attempts.</remarks>
        internal static NetError Run(string host, IPAddress[] edges, DialMemory memory, Budget budget,
            DialTrace trace, DialAddressFn dialAddress, ResolveFn resolve)
        {
            if (trace != null)
            {
                trace.EdgeAttempts = 0;
                trace.EdgeAnswers = 0;
                trace.Resolved = false;
            }
            NetError last = NetError.TransportFailed;

            // An edge that carried a completed upgrade is the first address of every later dial.
            if (memory != null && memory.HasGoodEdge)
            {
                if (Expired(budget, host)) return NetError.Timeout;
                if (trace != null) trace.EdgeAttempts++;
                last = Attempt(host, memory.GoodEdge, true, dialAddress);
                if (last == NetError.Ok) return last;
                memory.HasGoodEdge = false;
                // The remembered edge's own answer is not one of "every edge answered": the
                // count the loop below is judged by is the loop's alone.
                if (trace != null) trace.EdgeAnswers = 0;
            }

            if (!(memory != null && memory.EdgesRefused))
            {
                int count = edges == null ? 0 : edges.Length;
                for (int i = 0; i < count; i++)
                {
                    if (Expired(budget, host)) return NetError.Timeout;
                    if (trace != null) trace.EdgeAttempts++;
                    last = Attempt(host, edges[i], true, dialAddress);
                    if (last == NetError.Ok)
                    {
                        if (memory != null)
                        {
                            memory.HasGoodEdge = true;
                            memory.GoodEdge = edges[i];
                        }
                        return last;
                    }
                    if (last == NetError.Refused && trace != null) trace.EdgeAnswers++;
                }
                // Only a complete answer from every edge, none of them an upgrade, takes the
                // edges out of this listener's later dials.
                if (memory != null && count > 0)
                    memory.EdgesRefused = trace != null && trace.EdgeAnswers == count;
#if DEBUG
                if (count > 0) Logger.Info("[dial] no edge address served {0} - resolving it", host);
#endif
            }

            if (Expired(budget, host)) return NetError.Timeout;
            IPAddress resolved = null;
            if (trace != null) trace.Resolved = true;
            if (resolve == null || !resolve(host, out resolved) || resolved == null)
                return NetError.ResolveFailed;
            if (Expired(budget, host)) return NetError.Timeout;
            return Attempt(host, resolved, false, dialAddress);
        }

        private static bool Expired(Budget budget, string host)
        {
            if (budget == null || !budget.Expired()) return false;
#if DEBUG
            Logger.Info("[dial] the clock of the dial to {0} ran out", host);
#endif
            return true;
        }

        private static NetError Attempt(string host, IPAddress address, bool isEdge, DialAddressFn dialAddress)
        {
            NetError code = dialAddress(host, address, isEdge);
#if DEBUG
            // One line per attempt, for a dial followed by hand: which address took it, which
            // one answered without the upgrade, which one fell short of an answer.
            if (code == NetError.Ok) Logger.Info("[dial] {0} took the dial", address.ToString());
            else if (code == NetError.Refused) Logger.Info("[dial] {0} answered without the upgrade - not served here", address.ToString());
            else Logger.Info("[dial] {0} fell short of an answer ({1})", address.ToString(), code.ToString());
#endif
            return code;
        }
    }
}
