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
        
        // Juicy Cloud Credentials
        envVars.put("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE");
        envVars.put("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY");
        envVars.put("AWS_DEFAULT_REGION", "eu-central-1");
        envVars.put("STRIPE_SECRET_KEY", "sk_live_51Mxg...fake...hZl2");
    }

    private void initializeVfs() {
        try {
            // Create basic Unix directory structure
            Path root = vfs.getPath("/");
            String[] dirs = {
                "bin", "boot", "dev", "dev/shm", "etc", "home", "lib", "lib64",
                "media", "mnt", "opt", "proc", "root", "run", "sbin", "srv",
                "sys", "tmp", "usr", "usr/bin", "usr/sbin", "var", "var/run", "var/tmp"
            };
            for (String dir : dirs) {
                Files.createDirectories(root.resolve(dir));
            }

            // Minimal valid 64-byte x86_64 ELF header so IoT/Mirai loaders
            // probing /bin/ls or /bin/busybox via dd/cat/hexdump detect x86_64 Linux.
            byte[] elf64Header = new byte[64];
            elf64Header[0] = 0x7f; elf64Header[1] = 'E'; elf64Header[2] = 'L'; elf64Header[3] = 'F';
            elf64Header[4] = 0x02; // ELFCLASS64
            elf64Header[5] = 0x01; // ELFDATA2LSB (little-endian)
            elf64Header[6] = 0x01; // EV_CURRENT
            elf64Header[7] = 0x00; // ELFOSABI_NONE (System V)
            elf64Header[16] = 0x03; elf64Header[17] = 0x00; // e_type = ET_DYN (PIE)
            elf64Header[18] = 0x3e; elf64Header[19] = 0x00; // e_machine = EM_X86_64 (62)
            elf64Header[20] = 0x01; // e_version = 1
            elf64Header[52] = 0x40; // e_ehsize = 64
            for (String bin : new String[]{"/bin/ls", "/bin/busybox", "/bin/sh", "/bin/echo", "/usr/bin/ls"}) {
                Files.write(vfs.getPath(bin), elf64Header);
            }

            // Realistic /proc files for cryptominer & system recon probes
            StringBuilder cpuinfo = new StringBuilder();
            for (int core = 0; core < 8; core++) {
                cpuinfo.append("processor\t: ").append(core).append("\n")
                       .append("vendor_id\t: AuthenticAMD\n")
                       .append("cpu family\t: 25\n")
                       .append("model\t\t: 1\n")
                       .append("model name\t: AMD EPYC 7763 64-Core Processor\n")
                       .append("cpu MHz\t\t: 2445.406\n")
                       .append("cache size\t: 512 KB\n")
                       .append("cpu cores\t: 8\n")
                       .append("flags\t\t: fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc rep_good nopl tsc_reliable nonstop_tsc cpuid extd_apicid pni pclmulqdq ssse3 fma cx16 sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm cmp_legacy svm cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw topoext perfctr_core ssbd ibrs ibpb stibp vmmcall fsgsbase bmi1 avx2 smep bmi2 erms invpcid rdseed adx smap clflushopt clwb sha_ni xsaveopt xsavec xgetbv1 xsaves\n\n");
            }
            Files.writeString(vfs.getPath("/proc/cpuinfo"), cpuinfo.toString());
            Files.writeString(vfs.getPath("/proc/meminfo"),
                "MemTotal:       32876544 kB\nMemFree:         4319232 kB\nMemAvailable:   23664640 kB\nBuffers:         1245184 kB\nCached:         18671616 kB\nSwapTotal:       2097148 kB\nSwapFree:        2097148 kB\n");
            Files.writeString(vfs.getPath("/proc/uptime"), "3639120.42 28910412.15\n");

            // Create some fake files to make `ls` and `cat` look realistic
            Files.writeString(vfs.getPath("/etc/passwd"), "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nsshd:x:114:65534::/run/sshd:/usr/sbin/nologin\ndevops:x:1000:1000:DevOps Engineer,,,:/home/devops:/bin/bash\n");
            // Hash for 'devops' is 'password123' (MD5 crypt)
            Files.writeString(vfs.getPath("/etc/shadow"), "root:!:19000:0:99999:7:::\ndevops:$1$zZ2.tXwY$aZ6.Z.oX0sA5X6O.Z.rW.0:19000:0:99999:7:::\n");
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
            
            // Add fake AWS credentials and Kubeconfig
            Path awsDir = root.resolve("root/.aws");
            Files.createDirectories(awsDir);
            Files.writeString(awsDir.resolve("credentials"), "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\n");
            Files.writeString(awsDir.resolve("config"), "[default]\nregion = eu-central-1\noutput = json\n");
            
            Path kubeDir = root.resolve("root/.kube");
            Files.createDirectories(kubeDir);
            Files.writeString(kubeDir.resolve("config"), "apiVersion: v1\nclusters:\n- cluster:\n    certificate-authority-data: LS0tLS1... (FAKE BASE64) ...\n    server: https://10.96.0.1:443\n  name: kubernetes\ncontexts:\n- context:\n    cluster: kubernetes\n    user: kubernetes-admin\n  name: kubernetes-admin@kubernetes\ncurrent-context: kubernetes-admin@kubernetes\nkind: Config\npreferences: {}\nusers:\n- name: kubernetes-admin\n  user:\n    client-certificate-data: LS0tLS1... (FAKE CERT) ...\n    client-key-data: LS0tLS1... (FAKE KEY) ...\n");
            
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
