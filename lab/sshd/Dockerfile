# Servidor SSH do laboratório: debian:12-slim -> OpenSSH 9.2
# (ainda aceita alguns algoritmos fracos para os testes; confirmar com ssh -Q).
FROM debian:12-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server openssh-client \
 && rm -rf /var/lib/apt/lists/* \
 && mkdir -p /run/sshd \
 && useradd -m -s /bin/bash lab && echo 'lab:lab-test-only' | chpasswd
COPY sshd_config /etc/ssh/sshd_config
EXPOSE 22
# Valida a configuração antes de arrancar
CMD ["sh", "-c", "sshd -t && exec /usr/sbin/sshd -D -e"]
