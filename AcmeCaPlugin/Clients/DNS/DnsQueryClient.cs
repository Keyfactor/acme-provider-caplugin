// Copyright 2025 Keyfactor
// Licensed under the Apache License, Version 2.0
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Threading;
using System.Threading.Tasks;
using DnsClient;

namespace Keyfactor.Extensions.CAPlugin.Acme.Clients.DNS
{
    /// <summary>
    /// Thrown when a DNS server could not give an answer (timeout, SERVFAIL, REFUSED, ...).
    /// An answer that the name or record doesn't exist is not an error.
    /// </summary>
    public class DnsQueryException : Exception
    {
        public DnsQueryException(string message, Exception inner = null) : base(message, inner) { }
    }

    /// <summary>
    /// The DNS queries the plugin makes, behind an interface so they can be faked in tests.
    /// </summary>
    public interface IDnsQueryClient
    {
        /// <summary>
        /// Returns the TXT values at <paramref name="name"/> as seen by <paramref name="server"/>.
        /// Each value is one TXT record with its character-strings joined. Returns an empty list
        /// when the name or the TXT record does not exist. Throws <see cref="DnsQueryException"/>
        /// when the server gives no usable answer.
        /// </summary>
        Task<IReadOnlyList<string>> QueryTxtAsync(IPEndPoint server, string name, CancellationToken cancellationToken = default);

        /// <summary>
        /// Returns the CNAME target owned by exactly <paramref name="name"/>, or null if there is
        /// none. Throws <see cref="DnsQueryException"/> when the server gives no usable answer.
        /// </summary>
        Task<string> QueryCnameAsync(IPEndPoint server, string name, CancellationToken cancellationToken = default);

        /// <summary>
        /// Returns the addresses of the name servers for <paramref name="domain"/>, using the
        /// system resolver. Diagnostic only; returns an empty list on any failure.
        /// </summary>
        Task<IReadOnlyList<IPAddress>> GetAuthoritativeServersAsync(string domain, CancellationToken cancellationToken = default);
    }

    /// <summary>
    /// <see cref="IDnsQueryClient"/> backed by DnsClient.NET, querying one server at a time with
    /// caching disabled so every check sees the server's current data.
    /// </summary>
    public sealed class DnsClientQueryClient : IDnsQueryClient
    {
        private static readonly TimeSpan QueryTimeout = TimeSpan.FromSeconds(3);
        private const int QueryRetries = 1;

        public async Task<IReadOnlyList<string>> QueryTxtAsync(IPEndPoint server, string name, CancellationToken cancellationToken = default)
        {
            var response = await QueryAsync(server, name, QueryType.TXT, cancellationToken);

            return response.Answers
                .OfType<DnsClient.Protocol.TxtRecord>()
                .Select(r => string.Concat(r.Text))
                .ToList();
        }

        public async Task<string> QueryCnameAsync(IPEndPoint server, string name, CancellationToken cancellationToken = default)
        {
            var response = await QueryAsync(server, name, QueryType.CNAME, cancellationToken);

            // A recursive resolver may return the whole chain in one answer. Take only the hop
            // owned by the name we asked about, so callers walk the chain one step at a time.
            var wanted = DnsNames.Normalize(name);
            var cname = response.Answers
                .OfType<DnsClient.Protocol.CNameRecord>()
                .FirstOrDefault(r => string.Equals(DnsNames.Normalize(r.DomainName.Value), wanted, StringComparison.OrdinalIgnoreCase));

            return cname?.CanonicalName.Value;
        }

        public async Task<IReadOnlyList<IPAddress>> GetAuthoritativeServersAsync(string domain, CancellationToken cancellationToken = default)
        {
            var servers = new List<IPAddress>();
            try
            {
                var client = new LookupClient();
                var result = await client.QueryAsync(domain, QueryType.NS, QueryClass.IN, cancellationToken);
                foreach (var ns in result.Answers.OfType<DnsClient.Protocol.NsRecord>())
                {
                    try
                    {
                        var a = await client.QueryAsync(ns.NSDName, QueryType.A, QueryClass.IN, cancellationToken);
                        servers.AddRange(a.Answers.OfType<DnsClient.Protocol.ARecord>().Select(r => r.Address));
                    }
                    catch (Exception) when (!cancellationToken.IsCancellationRequested)
                    {
                        // Diagnostic only: skip name servers that don't resolve.
                    }
                }
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
                // Diagnostic only.
            }
            return servers.Distinct().ToList();
        }

        private static async Task<IDnsQueryResponse> QueryAsync(IPEndPoint server, string name, QueryType type, CancellationToken cancellationToken)
        {
            var options = new LookupClientOptions(server)
            {
                UseCache = false,
                Timeout = QueryTimeout,
                Retries = QueryRetries,
                ThrowDnsErrors = false,
                ContinueOnDnsError = false,
            };
            var client = new LookupClient(options);

            IDnsQueryResponse response;
            try
            {
                response = await client.QueryAsync(name, type, QueryClass.IN, cancellationToken);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch (Exception ex)
            {
                throw new DnsQueryException($"{type} query for {name} to {server} failed: {ex.Message}", ex);
            }

            // NXDOMAIN is a real answer ("the name doesn't exist"); other error codes are not.
            if (response.HasError && response.Header.ResponseCode != DnsHeaderResponseCode.NotExistentDomain)
            {
                throw new DnsQueryException($"{type} query for {name} to {server} returned {response.Header.ResponseCode}: {response.ErrorMessage}");
            }

            return response;
        }
    }

    /// <summary>DNS name helpers shared by the DNS classes.</summary>
    public static class DnsNames
    {
        /// <summary>Strips one trailing dot and lowercases, for comparing names.</summary>
        public static string Normalize(string name)
        {
            if (string.IsNullOrEmpty(name))
                return name;
            return name.TrimEnd('.').ToLowerInvariant();
        }
    }
}
