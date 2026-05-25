package de.addereum.bagofhoney.shell;

import com.google.common.jimfs.Configuration;
import com.google.common.jimfs.Jimfs;

import java.io.IOException;
import java.nio.file.FileSystem;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;

public class ShellContext {
    private final FileSystem vfs;
    private Path currentDir;
    private final Map<String, String> envVars;
    private final String clientIp;
    private final int clientPort;

    public ShellContext(String clientIp, int clientPort) {
        this.clientIp = clientIp;
        this.clientPort = clientPort;
        
        // Create an isolated in-memory Unix-like file system for this session
        this.vfs = Jimfs.newFileSystem(Configuration.unix());
        this.envVars = new HashMap<>();
        
        initializeEnvironment();
        initializeVfs();
    }

    private void initializeEnvironment() {
        envVars.put("USER", "root");
        envVars.put("HOME", "/root");
        envVars.put("PWD", "/root");
        envVars.put("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin");
        envVars.put("SHELL", "/bin/bash");
        envVars.put("TERM", "xterm-256color");
        envVars.put("SHLVL", "1");
        envVars.put("_", "/usr/bin/bash");
    }

    private void initializeVfs() {
        try {
            // Create basic Unix directory structure
            Path root = vfs.getPath("/");
            String[] dirs = {"bin", "boot", "dev", "etc", "home", "lib", "lib64", "media", "mnt", "opt", "proc", "root", "run", "sbin", "srv", "sys", "tmp", "usr", "var"};
            for (String dir : dirs) {
                Files.createDirectories(root.resolve(dir));
            }

            // Create some fake files to make `ls` and `cat` look realistic
            Files.writeString(vfs.getPath("/etc/passwd"), "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsshd:x:114:65534::/run/sshd:/usr/sbin/nologin\n");
            Files.writeString(vfs.getPath("/etc/shadow"), "root:!:19000:0:99999:7:::\n");
            Files.writeString(vfs.getPath("/etc/hostname"), "k8s-worker-5\n");
            Files.writeString(vfs.getPath("/etc/hosts"), "127.0.0.1 localhost\n127.0.1.1 k8s-worker-5\n");
            Files.writeString(vfs.getPath("/etc/os-release"), "NAME=\"Ubuntu\"\nVERSION=\"20.04.4 LTS (Focal Fossa)\"\nID=ubuntu\nID_LIKE=debian\nPRETTY_NAME=\"Ubuntu 20.04.4 LTS\"\nVERSION_ID=\"20.04\"\n");
            
            // Add fake bash history and SSH keys
            Files.writeString(vfs.getPath("/root/.bash_history"), "ls -la\napt update\napt upgrade -y\ndocker ps\nkubectl get pods -A\nnvidia-smi\nhtop\nexit\n");
            Path sshDir = root.resolve("root/.ssh");
            Files.createDirectories(sshDir);
            Files.writeString(sshDir.resolve("id_rsa"), "-----BEGIN OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAABlwAAAAdzc2gtcn\nNhAAAAAwEAAQAAAYEAm9J2bYV... (FAKE KEY) ...\n-----END OPENSSH PRIVATE KEY-----\n");
            Files.writeString(sshDir.resolve("id_rsa.pub"), "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCb0nZthV... user@k8s-worker-5\n");
            Files.writeString(sshDir.resolve("authorized_keys"), "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDN... devops@admin-node\n");
            
            // Set initial directory
            this.currentDir = vfs.getPath("/root");

        } catch (IOException e) {
            e.printStackTrace();
        }
    }

    public FileSystem getVfs() { return vfs; }
    public Path getCurrentDir() { return currentDir; }
    public void setCurrentDir(Path currentDir) { this.currentDir = currentDir; }
    public Map<String, String> getEnvVars() { return envVars; }
    public String getClientIp() { return clientIp; }
    public int getClientPort() { return clientPort; }
    
    // Helper to resolve paths relative to current directory
    public Path resolvePath(String pathStr) {
        Path p = vfs.getPath(pathStr);
        if (p.isAbsolute()) {
            return p.normalize();
        }
        return currentDir.resolve(p).normalize();
    }

    public void close() {
        try {
            vfs.close();
        } catch (IOException ignored) {}
    }
}
