# Contributing

- Build and run the offline tests: `dotnet build`, then `dotnet run --project tests/MsDnsp.Tests`.
- If you change the protocol code, also run the live tests against a **lab** DNS server, and say in the pull request which Windows
  Server or Samba version you used. Windows and Samba behave differently in several places.
- Base protocol code on Microsoft's MS-DNSP and MS-RPCE documents. Do not copy code from Samba or other GPL projects, because this
  project uses the MIT license.
- Use `corp.example`-style names in code and docs, never real server or domain names.
