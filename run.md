# INSTALLATION STEPS
1. Run `git clone https://github.com/alexrichardson10/CS-128H-Project`
2. Open PowerShell with administrator privileges.
   1. Run `Set-ExecutionPolicy Bypass -Scope Process -Force; [System.Net.ServicePointManager]::SecurityProtocol [System.Net.ServicePointManager]::SecurityProtocol -bor 3072; iex ((New-Object System.Net.Webclient).DownloadString('https://community.chocolatey.org/install.ps1'))`
   2. Run `choco install mkcert`
   3. Run `mkdir "$env:LOCALAPPDATA\cs_128h_project\certificates"`
   4. Run `mkcert -install`
   5. Run `mkcert -cert-file "$env:LOCALAPPDATA\cs_128h_project\certificates\server.pem" -key-file "$env:LoCALAPPDATA\cs_128h_project\certificates\server-key.pem" localhost 127.0.0.1 ::1`