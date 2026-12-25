# Privacidade — CI Guardião

- **Telemetria de terceiros: nenhuma.** Sem analytics, pixel ou fonte
  externa rastreável na demonstração.
- **Dado local fica local.** O que a interface guarda no navegador
  (localStorage/IndexedDB, quando usa) serve só ao funcionamento no
  próprio dispositivo, com expiração e caminho de apagar/exportar na
  própria interface quando há dado do usuário.
- **Minimização:** só o campo necessário à tarefa; nada de CPF, senha
  ou dado sensível em log, URL ou armazenamento em claro.
- **Base legal e finalidade:** execução da tarefa pedida pelo usuário;
  nenhum compartilhamento com terceiros além do serviço que o próprio
  usuário configurar explicitamente.
- **Direitos:** apagar os dados locais do navegador encerra o
  tratamento local; dúvidas pelo canal do SECURITY.md.

## Direitos do titular (LGPD art. 18, ESP-13, 2026-12-25)

O aplicativo lê os workflows do repositório escolhido no próprio computador e guarda, no armazenamento local da janela, o histórico das últimas 10 auditorias com caminho do repositório, nota, conceito, número de achados e instante. Os trechos citados no relatório já chegam mascarados do núcleo em Rust, para segredo inteiro não ir para o arquivo exportado. Nada é enviado a servidor do projeto.

Direitos garantidos sem custo algum para a pessoa: confirmar se há
tratamento, acessar os dados, corrigir dado incompleto, inexato ou
desatualizado, pedir anonimização, bloqueio ou eliminação de dado
desnecessário, excessivo ou tratado fora da lei, pedir portabilidade
quando aplicável, saber com quem houve compartilhamento, revogar
consentimento quando ele for a base do tratamento e se opor a
tratamento irregular. Como o dado fica no aparelho ou sob controle de
quem usa, a maior parte desses direitos se exerce direto no produto,
apagando, corrigindo ou exportando o que está guardado.

Canal nomeado para o que não se resolve no produto:
victorduarterabelo@gmail.com, o mesmo canal do SECURITY.md. O pedido
é atendido sem custo, com confirmação de recebimento e resposta sobre
o que foi feito. Registro: cada pedido recebido por esse canal é
anotado com data, direito pedido, providência tomada e data da
resposta, sem guardar cópia do dado pessoal além do necessário para
provar o atendimento.
