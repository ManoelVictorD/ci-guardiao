# Produto — CI Guardião

Auditoria local de workflows GitHub Actions em pt-BR, com correção em 1 clique — nada sai da sua máquina.

## Persona
Quem sente a dor que este projeto resolve, no contexto de uso real
descrito no README. Sem persona inventada além do uso documentado.

## Métrica de sucesso
A tarefa principal conclui sem erro e sem vazamento: suíte verde,
console limpo, demonstração abrindo e fluxo principal executável de
ponta a ponta por um usuário novo seguindo o "Como usar".

## Critérios de aceite
- Fluxo principal funciona como documentado, com estados de erro claros.
- Nenhum dado sai do dispositivo/serviço sem necessidade declarada
  (ver PRIVACY.md quando aplicável).
- Acessível por teclado, com foco visível e movimento reduzido.
- Regressão coberta por teste automatizado no CI.

## Árvore de oportunidade e solução (OST, baseline A131)

North Star registrada nesta passada a partir da métrica de sucesso
existente, como definição registrada e sem telemetria afirmada:
workflows auditados e corrigidos localmente, com nota de segurança
subindo sem nenhum conteúdo sair da máquina.

Resultado buscado: quem mantém repositório no GitHub fecha as portas
que campanhas como GhostAction e wfx-loot usaram para roubar segredo
pelo CI, sem revisar YAML à mão e sem enviar workflow para serviço de
terceiro.

Oportunidades, da dor documentada:

- Workflow é a identidade mais privilegiada e menos vigiada do
  repositório, e quase ninguém relê o YAML depois de criado.
- Ferramenta existente reporta em inglês no terminal e não corrige;
  o achado vira tarefa esquecida.
- Corrigir à mão action sem pin, permissão excessiva e segredo em
  comando exige saber o conserto exato de cada regra.
- Enviar o repositório para auditoria em nuvem expõe justamente o que
  se quer proteger.

Soluções comparadas:

| Solução | Veredito | Motivo |
|---|---|---|
| Aplicativo local que varre os workflows, explica em português claro e corrige em um clique o que tem conserto seguro (adotada) | Adotada | Junta achado, explicação e correção sem tirar nada da máquina |
| Só relatório em terminal, no estilo das ferramentas atuais | Descartada como produto principal | Reportar sem corrigir é o estado que já não funciona para quem não audita à mão |
| Auditoria hospedada com upload do repositório | Descartada | Pede confiança cega sobre o ativo mais sensível e cria conta, custo e superfície nova |
| Correção automática também nos achados de decisão humana, como exfiltração e segredo literal | Adiada com trava | Esses exigem revogar segredo e julgar intenção; automatizar sem prova de segurança pode apagar evidência do incidente |

Teste de suposição da próxima evolução: antes de ampliar regras,
testar se o usuário aplica a correção de um clique ou só lê o
relatório. Hipótese declarada antes de medir: em teste com mantenedores
reais, pelo menos 6 de 10 corrigem ao menos um achado na mesma sessão
em que veem a nota. Abaixo disso, a evolução prioritária vira reduzir o
medo de corrigir, com prévia da mudança mais clara, antes de regra nova.

## Classificação de Kano (baseline A158)

Origem declarada: hipótese fundamentada no uso documentado no README,
sem amostra de mantenedores e sem nenhum coeficiente de satisfação ou
de insatisfação inventado. Coeficiente só entra quando o par de
perguntas funcional e disfuncional for aplicado a amostra real.

| Funcionalidade | Classe | Justificativa |
|---|---|---|
| Varredura local de todos os workflows, sem enviar conteúdo para servidor | Obrigatória | Auditar vazamento vazando o workflow anula o produto |
| Achado explicado em português claro, com perigo e conserto | Obrigatória | Sem explicação, o usuário não sabe se pode corrigir |
| Correção que edita o texto do YAML preservando comentários e formatação | Obrigatória | Reescrever o arquivo inteiro destrói o histórico de leitura do mantenedor |
| Cobertura de regras dos ataques reais de CI | Desempenho | Cada regra nova fecha uma porta que campanha real já usou |
| Nota de segurança de 0 a 100 com contagem por severidade | Desempenho | Dá régua de progresso entre uma varredura e outra |
| Corrigir tudo de uma vez, da última linha para a primeira | Atrativa | Fecha a lista inteira sem quebrar número de linha no caminho |
| Exemplo vulnerável embutido para testar sem repositório à mão | Atrativa | Mostra o valor antes de apontar para o código de verdade |
| Histórico local das últimas varreduras | Indiferente para a maioria | Ajuda a lembrar, mas a nota atual é o que decide |
| Conta em nuvem com sincronização de relatórios | Reversa | Cria cópia remota de achado de segurança e conta para proteger, contra a proposta local |
| Trecho de workflow exibido sem mascarar valor com cara de segredo | Reversa | A tela da auditoria viraria o vazamento que ela deveria evitar |

Regra de lançamento: funcionalidade obrigatória incompleta reprova o
lançamento. Indiferente ou reversa não entra sem justificativa
registrada neste documento.
