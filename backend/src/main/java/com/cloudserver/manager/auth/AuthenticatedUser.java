package com.cloudserver.manager.auth;

import java.security.Principal;

public record AuthenticatedUser(String userId, String username, String sessionId) implements Principal {
    @Override
    public String getName() {
        return username;
    }
}
