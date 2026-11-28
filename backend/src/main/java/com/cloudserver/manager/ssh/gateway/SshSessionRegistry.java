package com.cloudserver.manager.ssh.gateway;

import com.cloudserver.manager.config.CsmProperties;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class SshSessionRegistry {

    public interface ActiveSessionHandle {
        void close(String reason);
    }

    private final ConcurrentHashMap<String, ActiveSessionHandle> activeSessions = new ConcurrentHashMap<>();
    private final CsmProperties properties;

    public SshSessionRegistry(CsmProperties properties) {
        this.properties = properties;
    }

    public boolean tryRegister(String sessionId, ActiveSessionHandle handle) {
        int max = Math.max(1, properties.getSsh().getMaxConcurrentSessions());
        synchronized (activeSessions) {
            if (activeSessions.size() >= max) {
                return false;
            }
            activeSessions.put(sessionId, handle);
            return true;
        }
    }

    public void unregister(String sessionId) {
        activeSessions.remove(sessionId);
    }

    public void closeAll(String reason) {
        List<ActiveSessionHandle> snapshot = new ArrayList<>(activeSessions.values());
        for (ActiveSessionHandle handle : snapshot) {
            try {
                handle.close(reason);
            } catch (Exception ignored) {
            }
        }
    }

    public int activeCount() {
        return activeSessions.size();
    }
}
