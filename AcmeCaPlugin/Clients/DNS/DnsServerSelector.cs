// Copyright 2025 Keyfactor
// Licensed under the Apache License, Version 2.0
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Net;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace Keyfactor.Extensions.CAPlugin.Acme.Clients.DNS
{
    /// <summary>
    /// The DNS servers chosen for one enrollment.
    /// </summary>
    public sealed class DnsServerSelection
    {
        public DnsServerSelection(IReadOnlyList<IPEndPoint> servers, bool isConfigured)
        {
            Servers = servers ?? throw new ArgumentNullException(nameof(servers));
            IsConfigured = isConfigured;
        }

        public IReadOnlyList<IPEndPoint> Servers { get; }

        /// <summary>True when the servers came from <c>DnsVerificationServer</c>; false for public resolvers.</summary>
        public bool IsConfigured { get; }

        public string Description =>
            $"{(IsConfigured ? "configured" : "public")}: {string.Join(", ", Servers.Select(s => s.ToString()))}";
    }

    /// <summary>
    /// One entry of <c>DnsVerificationServer</c>, before hostname resolution.
    /// </summary>
    public sealed class DnsServerEntry
    {
        public DnsServerEntry(string raw, IPAddress address, string hostName, int port)
        {
            Raw = raw;
            Address = address;
            HostName = hostName;
            Port = port;
        }

        public string Raw { get; }
        /// <summary>The IP address, or null when the entry is a hostname.</summary>
        public IPAddress Address { get; }
        /// <summary>The hostname, or null when the entry is an IP address.</summary>
        public string HostName { get; }
        public int Port { get; }
    }

    /// <summary>
    /// Builds the list of DNS servers used for TXT verification and CNAME resolution, from
    /// <c>DnsVerificationServer</c> and <c>DnsVerificationMode</c>. A configured value that
    /// cannot be used is an error; it never falls back to public resolvers silently.
    /// </summary>
    public static class DnsServerSelector
    {
        public const int DefaultDnsPort = 53;

        /// <summary>Public recursive resolvers, used only in Auto mode with nothing configured, or in Public mode.</summary>
        public static readonly IReadOnlyList<IPEndPoint> PublicResolvers = new[]
        {
            new IPEndPoint(IPAddress.Parse("8.8.8.8"), DefaultDnsPort),        // Google
            new IPEndPoint(IPAddress.Parse("8.8.4.4"), DefaultDnsPort),        // Google
            new IPEndPoint(IPAddress.Parse("1.1.1.1"), DefaultDnsPort),        // Cloudflare
            new IPEndPoint(IPAddress.Parse("1.0.0.1"), DefaultDnsPort),        // Cloudflare
            new IPEndPoint(IPAddress.Parse("208.67.222.222"), DefaultDnsPort), // OpenDNS
            new IPEndPoint(IPAddress.Parse("9.9.9.9"), DefaultDnsPort),        // Quad9
        };

        private static readonly Regex HostNamePattern = new Regex(
            @"^(?=.{1,253}\.?$)[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?(?:\.[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?)*\.?$",
            RegexOptions.CultureInvariant);

        /// <summary>
        /// Parses <c>DnsVerificationServer</c> into entries. Accepts IPv4, IPv4:port, IPv6,
        /// [IPv6]:port, hostname and hostname:port, separated by commas. Throws
        /// <see cref="ArgumentException"/> naming the first entry that can't be parsed.
        /// </summary>
        public static IReadOnlyList<DnsServerEntry> ParseEntries(string raw)
        {
            var entries = new List<DnsServerEntry>();
            if (string.IsNullOrWhiteSpace(raw))
                return entries;

            foreach (var part in raw.Split(','))
            {
                var item = part.Trim();
                if (item.Length == 0)
                    continue;
                entries.Add(ParseEntry(item));
            }

            return entries;
        }

        private static DnsServerEntry ParseEntry(string item)
        {
            // [IPv6] or [IPv6]:port
            if (item.StartsWith("[", StringComparison.Ordinal))
            {
                var close = item.IndexOf(']');
                if (close < 0)
                    throw Invalid(item, "missing ']'");

                var addressText = item.Substring(1, close - 1);
                if (!IPAddress.TryParse(addressText, out var v6))
                    throw Invalid(item, "not a valid IPv6 address");

                var rest = item.Substring(close + 1);
                var port = DefaultDnsPort;
                if (rest.Length > 0)
                {
                    if (!rest.StartsWith(":", StringComparison.Ordinal))
                        throw Invalid(item, "unexpected text after ']'");
                    port = ParsePort(item, rest.Substring(1));
                }
                return new DnsServerEntry(item, v6, null, port);
            }

            // Bare IP address (IPv4, or IPv6 without a port).
            if (IPAddress.TryParse(item, out var address) && (item.Count(c => c == ':') != 1))
                return new DnsServerEntry(item, address, null, DefaultDnsPort);

            // host:port or IPv4:port
            string host = item;
            int hostPort = DefaultDnsPort;
            var colon = item.LastIndexOf(':');
            if (colon >= 0)
            {
                if (item.IndexOf(':') != colon)
                    throw Invalid(item, "IPv6 addresses with a port must be written as [address]:port");
                host = item.Substring(0, colon);
                hostPort = ParsePort(item, item.Substring(colon + 1));
            }

            if (IPAddress.TryParse(host, out var hostAddress))
                return new DnsServerEntry(item, hostAddress, null, hostPort);

            if (!HostNamePattern.IsMatch(host) || host.All(c => char.IsDigit(c) || c == '.'))
                throw Invalid(item, "not a valid IP address or hostname");

            return new DnsServerEntry(item, null, host.TrimEnd('.'), hostPort);
        }

        private static int ParsePort(string item, string text)
        {
            if (!int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var port) || port < 1 || port > 65535)
                throw Invalid(item, "port must be a number from 1 to 65535");
            return port;
        }

        private static ArgumentException Invalid(string item, string reason) =>
            new ArgumentException($"DnsVerificationServer entry '{item}' is invalid: {reason}.");

        /// <summary>
        /// Checks the settings without resolving hostnames, for use when the connector is saved.
        /// Returns a list of problems; empty when valid.
        /// </summary>
        public static List<string> Validate(DnsVerificationMode mode, string raw)
        {
            var problems = new List<string>();
            IReadOnlyList<DnsServerEntry> entries;
            try
            {
                entries = ParseEntries(raw);
            }
            catch (ArgumentException ex)
            {
                problems.Add(ex.Message);
                return problems;
            }

            if (mode == DnsVerificationMode.ConfiguredOnly && entries.Count == 0)
                problems.Add("DnsVerificationMode is ConfiguredOnly, but DnsVerificationServer is empty. Set at least one DNS server.");

            return problems;
        }

        /// <summary>
        /// Chooses the servers for an enrollment and resolves hostnames.
        /// </summary>
        /// <param name="resolveHost">Hostname resolver; tests pass a fake. Defaults to the system resolver.</param>
        /// <exception cref="ArgumentException">A configured entry is invalid, or ConfiguredOnly has no servers.</exception>
        /// <exception cref="InvalidOperationException">A configured hostname could not be resolved.</exception>
        public static async Task<DnsServerSelection> SelectAsync(
            DnsVerificationMode mode,
            string raw,
            Func<string, Task<IPAddress[]>> resolveHost = null)
        {
            if (mode == DnsVerificationMode.Public)
                return new DnsServerSelection(PublicResolvers, isConfigured: false);

            var entries = ParseEntries(raw);
            if (entries.Count == 0)
            {
                if (mode == DnsVerificationMode.ConfiguredOnly)
                    throw new ArgumentException("DnsVerificationMode is ConfiguredOnly, but DnsVerificationServer is empty. Set at least one DNS server.");
                return new DnsServerSelection(PublicResolvers, isConfigured: false);
            }

            resolveHost ??= Dns.GetHostAddressesAsync;
            var servers = new List<IPEndPoint>();

            foreach (var entry in entries)
            {
                if (entry.Address != null)
                {
                    servers.Add(new IPEndPoint(entry.Address, entry.Port));
                    continue;
                }

                IPAddress[] addresses;
                try
                {
                    addresses = await resolveHost(entry.HostName);
                }
                catch (Exception ex)
                {
                    throw new InvalidOperationException(
                        $"DnsVerificationServer entry '{entry.Raw}' could not be resolved: {ex.Message}", ex);
                }

                if (addresses == null || addresses.Length == 0)
                    throw new InvalidOperationException($"DnsVerificationServer entry '{entry.Raw}' did not resolve to any address.");

                servers.AddRange(addresses.Select(a => new IPEndPoint(a, entry.Port)));
            }

            var distinct = servers
                .GroupBy(s => s.ToString(), StringComparer.OrdinalIgnoreCase)
                .Select(g => g.First())
                .ToList();

            return new DnsServerSelection(distinct, isConfigured: true);
        }
    }
}
