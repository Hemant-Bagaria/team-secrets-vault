# Team Secrets Vault

A command-line application where a team can safely store, share and manage
credentials such as passwords, API keys and tokens. It replaces pasting secrets
in chats or shared sheets with one tracked place for all of them.

## Tech stack

- Java 17
- MySQL through JDBC (planned)
- AES for secrets and PBKDF2 for master passwords (planned)
- Maven and JUnit 5

## Design

Layers: CLI menu -> services -> repositories -> MySQL.
The menu holds no business logic. Services depend on interfaces, and the real
implementations are connected in one place (`config/AppConfig`).

```
src/main/java/com/vault
  cli/        menus and console input/output
  service/    service interfaces (and placeholders for unbuilt ones)
  model/      data records shown by the menus
  config/     wiring of interfaces to implementations
  exception/  rule-violation errors shown to the user
```

## Run and test

```
mvn compile exec:java
mvn test
```
