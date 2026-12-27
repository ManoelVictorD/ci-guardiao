# SLO e recuperação: CI Guardião

- **Objetivo:** demonstração/serviço disponível e íntegro; orçamento
  de erro mensal de 1% das verificações de uptime (quando há uptime).
- **Detecção:** workflow de uptime/console do CI; falha abre alerta e
  só fecha com recuperação verificada, nunca por silêncio.
- **Recuperação:** rollback pela release anterior (docs/ROLLBACK.md);
  dado local do usuário não é tocado pela recuperação.
- **Revisão:** SLO e orçamento revistos a cada rotação de especialistas.

## Quando chamar uma pessoa (ESP-20, 2026-12-27)

O Guardião existe para apontar pipeline inseguro, então o alerta que
chama pessoa é o da própria ferramenta fora do ar de forma
confirmada pela sonda, ou a análise quebrando a ponto de devolver
veredito vazio para um pipeline com problema. Urgente porque quem
colou o YAML espera uma resposta antes do próximo merge; acionável
porque o caminho é restaurar a release anterior e rodar um pipeline
de exemplo conhecido; visível porque o veredito errado aparece na
tela. Falha única de sonda não acorda ninguém.
