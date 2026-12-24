Vagrant.configure("2") do |config|
  config.vm.box = "debian/bullseye64"
  config.vm.hostname = "ft-ping"
  config.vm.network "public_network", bridge: "wlo1"

  # Share this directory with the VM.
  config.vm.synced_folder ".", "/home/vagrant/ft_ping", type: "virtualbox"

  config.vm.provider "virtualbox" do |vb|
    vb.memory = 1024
    vb.cpus = 2
  end

  config.vm.provision "shell", inline: <<-SHELL
    sed -i '/security.debian.org/s/^/#/' /etc/apt/sources.list
    apt-get update
    apt-get install -y build-essential inetutils-ping tcpdump valgrind strace
  SHELL
end