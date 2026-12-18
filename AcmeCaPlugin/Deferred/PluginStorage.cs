using System;
using System.IO;

namespace Keyfactor.Extensions.CAPlugin.Acme.Deferred
{
    /// <summary>
    /// Where the plugin keeps files that must survive a restart (ACME accounts and pending
    /// orders), and what kind of environment it is running in.
    ///
    /// Containers and Kubernetes pods have an ephemeral filesystem: anything written outside a
    /// mounted volume is lost when the pod restarts or is rescheduled, and is not visible to other
    /// replicas. For deferred issuance that means a lost certificate, so the plugin warns when it
    /// is running in a container and storage was not explicitly pointed at a mounted volume.
    /// </summary>
    internal static class PluginStorage
    {
        /// <summary>
        /// Environment variable that sets the storage root for every CA on the Gateway, so a Helm
        /// chart or pod spec can point it at a mounted volume without editing each CA's settings.
        /// The CA's AccountStoragePath setting still takes precedence.
        /// </summary>
        public const string StoragePathEnvVar = "KEYFACTOR_ACME_STORAGE_PATH";

        public enum PathSource { Setting, EnvironmentVariable, Default }

        // Every member takes an optional environment lookup so tests can supply one without
        // touching process-wide state.
        private static string Env(Func<string, string> env, string name) =>
            (env ?? Environment.GetEnvironmentVariable)(name);

        /// <summary>Kubernetes sets KUBERNETES_SERVICE_HOST in every pod.</summary>
        public static bool IsKubernetes(Func<string, string> env = null) =>
            !string.IsNullOrEmpty(Env(env, "KUBERNETES_SERVICE_HOST"));

        /// <summary>
        /// True in Kubernetes, in official .NET container images (DOTNET_RUNNING_IN_CONTAINER),
        /// or under Docker (/.dockerenv).
        /// </summary>
        public static bool IsContainer(Func<string, string> env = null) =>
            IsKubernetes(env) ||
            string.Equals(Env(env, "DOTNET_RUNNING_IN_CONTAINER"), "true", StringComparison.OrdinalIgnoreCase) ||
            (env == null && File.Exists("/.dockerenv"));

        /// <summary>Pod name in Kubernetes (HOSTNAME), machine name elsewhere.</summary>
        public static string InstanceName => GetInstanceName();

        public static string GetInstanceName(Func<string, string> env = null) =>
            !string.IsNullOrWhiteSpace(Env(env, "HOSTNAME")) ? Env(env, "HOSTNAME") : Environment.MachineName;

        /// <summary>
        /// Resolves the storage root: the AccountStoragePath setting, then the
        /// KEYFACTOR_ACME_STORAGE_PATH environment variable, then the platform default
        /// (%APPDATA%\AcmeAccounts, or ./AcmeAccounts where APPDATA isn't set).
        /// </summary>
        public static (string Path, PathSource Source) ResolveBasePath(string configured, Func<string, string> env = null)
        {
            if (!string.IsNullOrWhiteSpace(configured))
                return (configured.Trim(), PathSource.Setting);

            var fromEnv = Env(env, StoragePathEnvVar);
            if (!string.IsNullOrWhiteSpace(fromEnv))
                return (fromEnv.Trim(), PathSource.EnvironmentVariable);

            var appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
            var root = string.IsNullOrEmpty(appData) ? Directory.GetCurrentDirectory() : appData;
            return (System.IO.Path.Combine(root, "AcmeAccounts"), PathSource.Default);
        }

        /// <summary>
        /// A warning to log when the plugin is containerized but storage is on the default,
        /// ephemeral path; null when there's nothing to warn about.
        /// </summary>
        public static string EphemeralStorageWarning(string path, PathSource source, Func<string, string> env = null)
        {
            if (source != PathSource.Default || !IsContainer(env))
                return null;

            var where = IsKubernetes(env) ? $"Kubernetes pod '{GetInstanceName(env)}'" : "a container";
            return $"The ACME plugin is running in {where} and is storing ACME accounts and pending orders at " +
                   $"'{path}', which is on the container's own filesystem. That storage is lost when the pod " +
                   "restarts and is not shared between replicas, so a pending certificate can be lost. Mount a " +
                   "persistent volume (ReadWriteMany if the Gateway runs more than one replica) and set the CA's " +
                   $"AccountStoragePath, or the {StoragePathEnvVar} environment variable, to its mount path.";
        }
    }
}
