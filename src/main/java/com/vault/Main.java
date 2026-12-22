package com.vault;

import com.vault.cli.ConsoleIO;
import com.vault.cli.InputClosedException;
import com.vault.cli.StartMenu;
import com.vault.config.AppConfig;

public class Main {
    public static void main(String[] args) {
        ConsoleIO io = new ConsoleIO();
        try {
            new StartMenu(io, AppConfig.createServices()).run();
            io.info("Goodbye.");
        } catch (InputClosedException e) {
            io.blank();
            io.info("Input closed. Goodbye.");
        }
    }
}
