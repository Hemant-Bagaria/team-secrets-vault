package com.vault.exception;

import java.sql.SQLException;

public class DatabaseException extends VaultException {
    private static final System.Logger LOGGER = System.getLogger(DatabaseException.class.getName());

    public DatabaseException(String message) {
        super(message);
    }

    public DatabaseException(String message, SQLException cause) {
        super(message, cause);
        LOGGER.log(System.Logger.Level.DEBUG, message, cause);
    }

    public static DatabaseException failed(SQLException cause) {
        return new DatabaseException("The database operation failed.", cause);
    }
}
