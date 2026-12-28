package com.vault;

import com.vault.cli.ConsoleIO;
import com.vault.cli.InputClosedException;
import com.vault.cli.StartMenu;
import com.vault.config.AppConfig;
import com.vault.exception.VaultException;

public class Main {
    public static void main(String[] args) {
        ConsoleIO io = new ConsoleIO();
        try {
            new StartMenu(io, AppConfig.createServices()).run();
            io.info("Goodbye.");
        } catch (VaultException e) {
            io.error(e.getMessage());
        } catch (InputClosedException e) {
            io.blank();
            io.info("Input closed. Goodbye.");
        } catch (RuntimeException e) {
            io.error("The vault stopped because of an unexpected error.");
        }
    }
}
