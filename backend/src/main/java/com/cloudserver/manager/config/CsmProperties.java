package com.cloudserver.manager.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.List;

@ConfigurationProperties(prefix = "csm")
public class CsmProperties {

    private String dataDir = "./data";
    private Auth auth = new Auth();
    private Vault vault = new Vault();
    private Network network = new Network();
    private Providers providers = new Providers();
    private Ssh ssh = new Ssh();

    public String getDataDir() {
        return dataDir;
    }

    public void setDataDir(String dataDir) {
        this.dataDir = dataDir;
    }

    public Auth getAuth() {
        return auth;
    }

    public void setAuth(Auth auth) {
        this.auth = auth;
    }

    public Vault getVault() {
        return vault;
    }

    public void setVault(Vault vault) {
        this.vault = vault;
    }

    public Network getNetwork() {
        return network;
    }

    public void setNetwork(Network network) {
        this.network = network;
    }

    public Providers getProviders() {
        return providers;
    }

    public void setProviders(Providers providers) {
        this.providers = providers;
    }

    public Ssh getSsh() {
        return ssh;
    }

    public void setSsh(Ssh ssh) {
        this.ssh = ssh;
    }

    public static class Auth {
        private String rpId = "localhost";
        private String rpName = "Cloud Server Manager";
        private List<String> allowedOrigins = List.of("http://localhost:5173", "http://localhost:37701");
        private int sessionTtlHours = 168;
        private int preAuthTtlSeconds = 180;
        private int ipMaxFailures = 10;
        private int ipWindowSeconds = 300;
        private int accountMaxFailures = 15;
        private int accountWindowSeconds = 900;
        private int accountCooldownSeconds = 600;
        private int globalMaxFailures = 30;
        private int globalWindowSeconds = 900;
        private int globalCooldownSeconds = 600;
        private int maxPreAuthFailures = 5;
        private int maxTrackedIps = 10000;

        public String getRpId() {
            return rpId;
        }

        public void setRpId(String rpId) {
            this.rpId = rpId;
        }

        public String getRpName() {
            return rpName;
        }

        public void setRpName(String rpName) {
            this.rpName = rpName;
        }

        public List<String> getAllowedOrigins() {
            return allowedOrigins;
        }

        public void setAllowedOrigins(List<String> allowedOrigins) {
            this.allowedOrigins = allowedOrigins;
        }

        public int getSessionTtlHours() {
            return sessionTtlHours;
        }

        public void setSessionTtlHours(int sessionTtlHours) {
            this.sessionTtlHours = sessionTtlHours;
        }

        public int getPreAuthTtlSeconds() {
            return preAuthTtlSeconds;
        }

        public void setPreAuthTtlSeconds(int preAuthTtlSeconds) {
            this.preAuthTtlSeconds = preAuthTtlSeconds;
        }

        public int getIpMaxFailures() {
            return ipMaxFailures;
        }

        public void setIpMaxFailures(int ipMaxFailures) {
            this.ipMaxFailures = ipMaxFailures;
        }

        public int getIpWindowSeconds() {
            return ipWindowSeconds;
        }

        public void setIpWindowSeconds(int ipWindowSeconds) {
            this.ipWindowSeconds = ipWindowSeconds;
        }

        public int getAccountMaxFailures() {
            return accountMaxFailures;
        }

        public void setAccountMaxFailures(int accountMaxFailures) {
            this.accountMaxFailures = accountMaxFailures;
        }

        public int getAccountWindowSeconds() {
            return accountWindowSeconds;
        }

        public void setAccountWindowSeconds(int accountWindowSeconds) {
            this.accountWindowSeconds = accountWindowSeconds;
        }

        public int getAccountCooldownSeconds() {
            return accountCooldownSeconds;
        }

        public void setAccountCooldownSeconds(int accountCooldownSeconds) {
            this.accountCooldownSeconds = accountCooldownSeconds;
        }

        public int getGlobalMaxFailures() {
            return globalMaxFailures;
        }

        public void setGlobalMaxFailures(int globalMaxFailures) {
            this.globalMaxFailures = globalMaxFailures;
        }

        public int getGlobalWindowSeconds() {
            return globalWindowSeconds;
        }

        public void setGlobalWindowSeconds(int globalWindowSeconds) {
            this.globalWindowSeconds = globalWindowSeconds;
        }

        public int getGlobalCooldownSeconds() {
            return globalCooldownSeconds;
        }

        public void setGlobalCooldownSeconds(int globalCooldownSeconds) {
            this.globalCooldownSeconds = globalCooldownSeconds;
        }

        public int getMaxPreAuthFailures() {
            return maxPreAuthFailures;
        }

        public void setMaxPreAuthFailures(int maxPreAuthFailures) {
            this.maxPreAuthFailures = maxPreAuthFailures;
        }

        public int getMaxTrackedIps() {
            return maxTrackedIps;
        }

        public void setMaxTrackedIps(int maxTrackedIps) {
            this.maxTrackedIps = maxTrackedIps;
        }
    }

    public static class Vault {
        private int argon2MemoryKb = 65536;
        private int argon2Iterations = 3;
        private int argon2Parallelism = 1;
        private int maxConcurrentKdf = 2;
        private long kdfAcquireTimeoutMs = 3000;

        public int getArgon2MemoryKb() {
            return argon2MemoryKb;
        }

        public void setArgon2MemoryKb(int argon2MemoryKb) {
            this.argon2MemoryKb = argon2MemoryKb;
        }

        public int getArgon2Iterations() {
            return argon2Iterations;
        }

        public void setArgon2Iterations(int argon2Iterations) {
            this.argon2Iterations = argon2Iterations;
        }

        public int getArgon2Parallelism() {
            return argon2Parallelism;
        }

        public void setArgon2Parallelism(int argon2Parallelism) {
            this.argon2Parallelism = argon2Parallelism;
        }

        public int getMaxConcurrentKdf() {
            return maxConcurrentKdf;
        }

        public void setMaxConcurrentKdf(int maxConcurrentKdf) {
            this.maxConcurrentKdf = maxConcurrentKdf;
        }

        public long getKdfAcquireTimeoutMs() {
            return kdfAcquireTimeoutMs;
        }

        public void setKdfAcquireTimeoutMs(long kdfAcquireTimeoutMs) {
            this.kdfAcquireTimeoutMs = kdfAcquireTimeoutMs;
        }
    }

    public static class Network {
        private String geoipFile = "";
        private int proxyConnectTimeoutMs = 8000;
        private int proxyResponseTimeoutMs = 15000;
        private List<String> proxyTestUrls = List.of(
                "https://api.ipify.org?format=json",
                "https://api-ipv4.ip.sb/ip"
        );

        public String getGeoipFile() {
            return geoipFile;
        }

        public void setGeoipFile(String geoipFile) {
            this.geoipFile = geoipFile;
        }

        public int getProxyConnectTimeoutMs() {
            return proxyConnectTimeoutMs;
        }

        public void setProxyConnectTimeoutMs(int proxyConnectTimeoutMs) {
            this.proxyConnectTimeoutMs = proxyConnectTimeoutMs;
        }

        public int getProxyResponseTimeoutMs() {
            return proxyResponseTimeoutMs;
        }

        public void setProxyResponseTimeoutMs(int proxyResponseTimeoutMs) {
            this.proxyResponseTimeoutMs = proxyResponseTimeoutMs;
        }

        public List<String> getProxyTestUrls() {
            return proxyTestUrls;
        }

        public void setProxyTestUrls(List<String> proxyTestUrls) {
            this.proxyTestUrls = proxyTestUrls;
        }
    }

    public static class Providers {
        private String ph24BaseUrl = "https://ph24.io/api/v1";
        private String gcpComputeBaseUrl = "https://compute.googleapis.com/compute/v1";
        private String gcpTokenUriOverride = "";
        private long gcpOperationPollTimeoutMs = 15000L;

        public String getPh24BaseUrl() {
            return ph24BaseUrl;
        }

        public void setPh24BaseUrl(String ph24BaseUrl) {
            this.ph24BaseUrl = ph24BaseUrl;
        }

        public String getGcpComputeBaseUrl() {
            return gcpComputeBaseUrl;
        }

        public void setGcpComputeBaseUrl(String gcpComputeBaseUrl) {
            this.gcpComputeBaseUrl = gcpComputeBaseUrl;
        }

        public String getGcpTokenUriOverride() {
            return gcpTokenUriOverride;
        }

        public void setGcpTokenUriOverride(String gcpTokenUriOverride) {
            this.gcpTokenUriOverride = gcpTokenUriOverride;
        }

        public long getGcpOperationPollTimeoutMs() {
            return gcpOperationPollTimeoutMs;
        }

        public void setGcpOperationPollTimeoutMs(long gcpOperationPollTimeoutMs) {
            this.gcpOperationPollTimeoutMs = gcpOperationPollTimeoutMs;
        }
    }

    public static class Ssh {
        private int wsTicketTtlSeconds = 30;
        private int connectTimeoutMs = 10000;
        private int authTimeoutMs = 10000;
        private int heartbeatIntervalSeconds = 30;
        private int maxConcurrentSessions = 20;

        public int getWsTicketTtlSeconds() {
            return wsTicketTtlSeconds;
        }

        public void setWsTicketTtlSeconds(int wsTicketTtlSeconds) {
            this.wsTicketTtlSeconds = wsTicketTtlSeconds;
        }

        public int getConnectTimeoutMs() {
            return connectTimeoutMs;
        }

        public void setConnectTimeoutMs(int connectTimeoutMs) {
            this.connectTimeoutMs = connectTimeoutMs;
        }

        public int getAuthTimeoutMs() {
            return authTimeoutMs;
        }

        public void setAuthTimeoutMs(int authTimeoutMs) {
            this.authTimeoutMs = authTimeoutMs;
        }

        public int getHeartbeatIntervalSeconds() {
            return heartbeatIntervalSeconds;
        }

        public void setHeartbeatIntervalSeconds(int heartbeatIntervalSeconds) {
            this.heartbeatIntervalSeconds = heartbeatIntervalSeconds;
        }

        public int getMaxConcurrentSessions() {
            return maxConcurrentSessions;
        }

        public void setMaxConcurrentSessions(int maxConcurrentSessions) {
            this.maxConcurrentSessions = maxConcurrentSessions;
        }
    }
}
