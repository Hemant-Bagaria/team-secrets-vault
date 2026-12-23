package com.vault.exception;

import java.sql.SQLException;

public class DatabaseException extends VaultException {
    public DatabaseException(String message) {
        super(message);
    }

    public DatabaseException(String message, SQLException cause) {
        super(message, cause);
    }

    public static DatabaseException failed(SQLException cause) {
        return new DatabaseException("Database error: " + cause.getMessage(), cause);
    }
}
