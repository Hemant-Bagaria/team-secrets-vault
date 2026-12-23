package com.vault.model;

public record UserAccount(long id, String username, StoredCredentials credentials, LoginState loginState) {
    public User toUser() {
        return new User(id, username);
    }

    public UserAccount withLoginState(LoginState newLoginState) {
        return new UserAccount(id, username, credentials, newLoginState);
    }
}
