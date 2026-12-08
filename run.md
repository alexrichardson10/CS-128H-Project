# INSTALLATION STEPS
1. Run `git clone https://github.com/alexrichardson10/CS-128H-Project`
2. Open PowerShell with administrator privileges.
   1. Run `Set-ExecutionPolicy Bypass -Scope Process -Force; [System.Net.ServicePointManager]::SecurityProtocol [System.Net.ServicePointManager]::SecurityProtocol -bor 3072; iex ((New-Object System.Net.Webclient).DownloadString('https://community.chocolatey.org/install.ps1'))`
   2. Run `choco install mkcert`
   3. Run `mkdir "$env:LOCALAPPDATA\cs_128h_project\certificates"`
   4. Run `mkcert -install`
   5. Run `mkcert -cert-file "$env:LOCALAPPDATA\cs_128h_project\certificates\server.pem" -key-file "$env:LoCALAPPDATA\cs_128h_project\certificates\server-key.pem" localhost 127.0.0.1 ::1`
3. Install Firefox.
   1. Navigate to `about:config`
   2. Set preference `network.http.http3.alt-svc-mapping-for-testing` to `127.0.0.1;h3=":12345`
   3. Set preference `network.http.http3.disable_when_third_party_roots_found` to `false`
   4. Restart Firefox.
4. Run `cargo run`
5. Optionally, open Wireshark and start a capture on the Loopback interface with filter `udp.port == 12345`. This allows you to see more about what's happening under the hood, but is in no way required to run the program.
6. Open Firefox and navigate to https://127.0.0.1:12345/index.html.
7. Note- Sometimes the program must be ran and the page must be loaded several times to load properly.