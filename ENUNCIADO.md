# Enunciado

> Cópia do enunciado publicado no Moodle (Iscte, 2026/2027), para referência do grupo.

Criptografia Aplicada à Cibersegurança e Resiliência · Projeto final

### Enlace – Mensageiro P2P seguro

Conceção, implementação e análise de um protocolo de comunicação segura descentralizado

Organização | Condições  
---|---  
**Dimensão dos grupos** | 4 alunos  
**Data de entrega** | **10/Jan/2027 (EoD)**  
**Peso na classificação da UC** | 40%  
**Data de apresentação e discussão** | TBA  
  
#### Objetivo e âmbito

Pretende-se que os alunos concebam e implementem um protocolo que permita a dois pares em linha estabelecer uma sessão autenticada e trocar mensagens de texto com cifra extremo a extremo (E2E). Devem demonstrar a proteção de sessões anteriores já encerradas (_Forward Secrecy_ , FS) e explicar os limites das garantias obtidas.

Cada entidade/par pode iniciar e aceitar sessões. Podem usar um nó central de arranque para que as diferentes entidades em comunicação se possam descobrir. Este nó de arranque pode anunciar endereços. A confiança nas identidades e a proteção das mensagens são responsabilidade das entidades. A troca de mensagens é direta entre as entidades.

Para facilitar a utilização por parte dos utilizadores deve existir uma interface gráfica. O protótipo deve permitir executar, numa máquina ou em contentores, pelo menos três nós em simultâneo, com perfis distintos. Cada sessão é entre duas entidades.

##### Restrições técnicas

A linguagem, as primitivas criptográficas e os parâmetros são de escolha livre e fundamentada. Usem bibliotecas criptográficas estabelecidas e mantidas e o gerador criptográfico seguro do sistema operativo ou da biblioteca. Implementem o estabelecimento de sessão e o processamento de mensagens. Usem as bibliotecas para as primitivas e evitem dependências que forneçam o protocolo completo.

O protocolo de aplicação deve cumprir as garantias sobre um transporte em claro. Se a biblioteca de rede cifrar o transporte, recolham também evidência ao nível do protocolo de aplicação para confirmar as garantias independentemente dessa cifra.

#### Modelo de ameaças

Identifiquem os ativos, as fronteiras de confiança e os pressupostos de cada propriedade. Para cada cenário A1–A6, indiquem que garantias se mantêm, quais são afetadas e se a análise combina capacidades de vários adversários.

ID e cenário | Capacidades consideradas  
---|---  
**A1 · Observação passiva** | Captura e conserva todo o tráfego, incluindo as mensagens de estabelecimento de sessão.  
**A2 · Controlo do canal** | Interceta, injeta, altera, atrasa, reordena, repete e elimina mensagens.  
**A3 · Nó malicioso** | Participa na rede, incluindo como nó de arranque, e divulga informação falsa sobre pares ou respetivo material público.  
**A4 · Exposição de uma sessão ativa** | Obtém uma cópia integral do estado criptográfico de uma sessão ativa de um nó num instante t, incluindo as chaves de sessão e quaisquer segredos efémeros ainda presentes.  
**A5 · Acesso aos ficheiros** | Obtém uma cópia dos ficheiros locais de um utilizador sem conhecer a sua palavra-passe. Pode tentar adivinhá-la offline.  
**A6 · Compromisso de identidade** | Obtém a chave privada de identidade de longa duração de um utilizador. Pode tentar fazer-se passar por ele perante contactos que ainda confiem nessa chave.  
  
Distingam os efeitos de expor as chaves de uma sessão ativa e de expor a chave privada de identidade. Um adversário com acesso persistente ao dispositivo pode observar mensagens em claro e obter os segredos das sessões estabelecidas durante esse acesso.

Anonimato, ocultação de metadados e resistência à negação de serviço ficam fora do âmbito obrigatório. Documentem ainda os limites decorrentes de perda de mensagens, reinícios, ficheiros de registo, cópias de segurança e controlo ativo do canal.

#### Requisitos funcionais

Na seguinte tabela podem encontrar os requisitos funcionais que o vosso trabalho deve implementar e desenvolver.

ID | Comportamento obrigatório  
---|---  
**RF1** | Gerar localmente uma identidade criptográfica de longa duração, sem registo central de nomes.  
**RF2** | Criar perfis protegidos por palavra-passe, voltar a abri-los e usar identidades distintas em instâncias simultâneas.  
**RF3** | Configurar ou descobrir pares e indicar como se obtém o respetivo endereço.  
**RF4** | Disponibilizar e obter material público sem autoridade central de confiança. Verificar a sua associação à identidade esperada segundo o método de confiança documentado.  
**RF5** | Estabelecer sessões entre pares sem comunicação prévia. Assinalar o estado de confiança até à verificação mútua.  
**RF6** | Trocar mensagens de texto entre os pares de uma sessão autenticada. Cada nova sessão é estabelecida com material efémero fresco e tem chaves próprias. Podem usar um transporte fiável e ordenado.  
**RF7** | Verificar a identidade por um canal independente. Avisar perante uma mudança de chave, suspender a confiança anterior e exigir nova verificação.  
**RF8** | Operar perfis, pares, contactos, sessões e mensagens pela interface escolhida, com estado de verificação visível.  
  
#### Requisitos de segurança

Nesta tabela podem encontrar os principais requisitos de segurança que devem ser garantidos.

ID | Garantia ou condição obrigatória  
---|---  
**RS1** | Proteger a confidencialidade e a integridade do conteúdo de cada mensagem com [cifra autenticada](https://moodle26.iscte-iul.pt/mod/lesson/view.php?id=59519 "Cifra Autenticada"), sob os pressupostos do protocolo.  
**RS2** | Autenticar mutuamente os pares quando ambos tiverem verificado a identidade do interlocutor. Vincular a autenticação ao estabelecimento de sessão.  
**RS3** | Garantir _Forward Secrecy_ entre sessões. O tráfego de uma sessão encerrada deve permanecer protegido após a exposição das chaves de uma sessão posterior (A4) ou da chave de identidade (A6), desde que os segredos da sessão anterior tenham sido eliminados. Usem um acordo de chaves efémero autenticado.  
**RS4** | Rejeitar mensagens repetidas e adulteradas sem nova entrega à aplicação. Delimitar a proteção após reinício.  
**RS5** | Autenticar os campos do cabeçalho relevantes para interpretar e processar cada mensagem. Identificar os campos que permanecem visíveis.  
**RS6** | Guardar o material privado sob [cifra autenticada](https://moodle26.iscte-iul.pt/mod/lesson/view.php?id=59519 "Cifra Autenticada") com chave derivada da palavra-passe. Usar uma KDF (_Key Derivation Function_) própria para palavras-passe, sal aleatório e parâmetros justificados.  
**RS7** | Separar chaves por finalidade e, quando aplicável, por direção. Justificar a separação de domínios na derivação.  
**RS8** | Garantir a gestão de nonces exigida pela primitiva, incluindo a prevenção de reutilização do par chave/nonce após reinício ou tentativa de reenvio.  
**RS9** | Eliminar logicamente os segredos efémeros logo que deixem de ser necessários e as chaves de sessão quando esta termina. Expliquem os limites do apagamento no ambiente de execução escolhido.  
**RS10** | Vincular criptograficamente as mensagens à sessão, às identidades dos pares, à direção e ao contexto do protocolo, incluindo a versão quando aplicável.  
**RS11** | Só consolidar mudanças do estado criptográfico e entregar mensagens após as validações aplicáveis. Uma mensagem rejeitada deve deixar o estado de sessão utilizável.  
**RS12** | Validar formatos, comprimentos, parâmetros, chaves públicas e outros dados criptográficos recebidos de acordo com as primitivas e bibliotecas escolhidas.  
  
##### Como interpretar as garantias

A _Forward Secrecy_ protege o tráfego de sessões anteriores encerradas quando os respetivos segredos efémeros e chaves de sessão foram eliminados e não podem ser reconstruídos a partir dos segredos expostos mais tarde. A exposição das chaves de uma sessão ativa pode revelar as mensagens dessa sessão protegidas por elas, incluindo as já enviadas. O texto em claro guardado ou já observado continua exposto.

Uma assinatura válida demonstra posse da chave privada correspondente à chave pública usada na verificação, sob os pressupostos da primitiva. Para associar essa chave à pessoa esperada, é necessária uma âncora de confiança. A confiança na primeira utilização (TOFU – _Trust On First Use_) deteta mudanças face ao primeiro contacto aceite. A segurança desse primeiro contacto depende de como foi validado. Se a chave de identidade for comprometida, tratem a revogação ou substituição e a nova verificação por um canal independente.

#### Especificação do protocolo

Especifiquem o protocolo de modo a permitir uma implementação compatível sem acesso ao código. Identifiquem as vossas decisões e as especificações de referência.

* Arquitetura, papéis, pressupostos, garantias e definição do que constitui uma sessão e uma identidade verificada.
* Formato e codificação das mensagens, incluindo tipos, campos, limites, ordem de bytes quando aplicável e regras de serialização do material autenticado.
* Diagrama de sequência do estabelecimento da sessão, da troca de mensagens e do encerramento. Descrevam os estados e as transições relevantes.
* Primitivas e parâmetros, tamanhos de chaves, fórmulas ou pseudocódigo de derivação, origem dos nonces e bytes efetivamente assinados ou autenticados.
* Ciclo de vida das chaves, da criação à eliminação. Regras de aceitação e rejeição de mensagens e comportamento perante erros e reinícios.

Justifiquem as garantias pela composição das primitivas, pelo modelo de ameaça e pelos ensaios. A prova formal é facultativa.

#### Demonstrações obrigatórias

Realizem os testes D1–D8 com os nós e dados fictícios do grupo em ambiente controlado. Para cada ensaio, entreguem o procedimento reproduzível, o requisito avaliado, os resultados esperado e observado e a evidência correspondente.

ID e ensaio | Evidência a apresentar  
---|---  
**D1 · Captura de tráfego** | Com A1, confirmar que o conteúdo das mensagens fica protegido ao nível da aplicação. Identificar metadados que permanecem observáveis.  
**D2 · _Forward Secrecy_ entre sessões** | Registar o tráfego de uma sessão de teste, encerrá-la e iniciar outra. Verificar, em ensaios separados, se a cópia do estado da sessão ativa (A4) ou a chave privada de identidade de teste (A6), juntamente com o tráfego capturado, permitem derivar as chaves da sessão encerrada. Confirmar a eliminação dos segredos dessa sessão e explicar por que motivo as chaves da sessão ativa podem expor o seu próprio tráfego.  
**D3 · Verificação de identidade** | Em ensaio controlado, fornecer ao cliente material público de teste que diverge da identidade esperada. Comparar a decisão de confiança antes e depois da verificação explícita. Explicar em que condições um intermediário seria aceite ou detetado, de acordo com o mecanismo escolhido.  
**D4 · Replay** | Reapresentar ao recetor de teste uma mensagem válida já aceite. Mostrar a rejeição e a ausência de nova entrega.  
**D5 · Adulteração** | Fornecer casos de teste com conteúdo cifrado e campos autenticados do cabeçalho alterados separadamente. Mostrar a rejeição de ambos.  
**D6 · Mudança de identidade** | Alterar a chave do contacto de teste. Mostrar o aviso, a perda do estado verificado e a recuperação de confiança após nova verificação.  
**D7 · Ficheiros locais** | Inspecionar uma cópia do perfil de teste com sessão encerrada. Confirmar a proteção do material privado, comparar abertura com palavra-passe correta e incorreta e discutir adivinhação offline.  
**D8 · Estado após rejeição** | Apresentar uma mensagem inválida antes de uma mensagem legítima. Mostrar que a rejeição não altera indevidamente o estado de receção e que a mensagem válida é aceite.  
  
##### Questões para a análise crítica

Aqui seguem algumas questões para a vossa análise crítica na realização do relatório (não é necessário apresentar uma seção separada com a resposta a cada uma das questões):

* Que alternativas criptográficas consideraram e que compromissos justificam as opções tomadas?
* Como poderia funcionar a entrega offline? Que dados seriam visíveis a intermediários e como se comparam os metadados expostos com os de uma aplicação centralizada à vossa escolha?
* O que permitem ataques Sybil ou de eclipse no mecanismo de descoberta escolhido? De que decisões do utilizador depende a verificação de identidades?
* Que limitações observaram e o que alterariam numa próxima versão?

#### Entregáveis

De seguida apresentam-se os diferentes resultados esperados deste trabalho, que devem submeter em local apropriado no Moodle - a única coisa que precisam submeter no Moodle é um **ficheiro PDF**.

Elemento | Conteúdo  
---|---  
**Protótipo** |  Código-fonte no Github (o link deve estar incluído no relatório), README de instalação e utilização, instruções para lançar três nós e testes ou procedimentos para reproduzir D1–D8. Os alunos devem incluir no repositório de Github todas as instruções e indicações necessárias, devidamente testadas, para reproduzir localmente o trabalho e as experiências - instruções incompletas ou incorretas que impeçam a reprodução local do vosso trabalho, são da responsabilidade dos alunos. Se acharem conveniente, podem incluir vídeos ilustrativos (opcional) - os mesmos devem estar no Github também.  
**Relatório** | Incluir arquitetura, modelo A1–A6, justificação das escolhas, especificação, resultados D1–D8, análise crítica, limitações, contributos individuais e declaração de utilização de IA.  
**Apresentação e defesa** | 10 minutos de apresentação com demonstração ao vivo, seguidos de até 10 minutos de perguntas, incluindo possíveis perguntas individuais aos elementos do grupo.  
  
Submetam o relatório em PDF no Moodle até à data indicada na primeira página. Incluam no relatório a ligação para o repositório, que deve estar disponível para avaliação até essa data. A apresentação e discussão decorrem em data a indicar.

##### Extensões opcionais

Após cumprir os requisitos obrigatórios, podem explorar entrega offline, conversas de grupo, acordo de chaves pós-quântico, histórico local cifrado, envio de ficheiros ou testes baseados em propriedades. Para cada extensão, indiquem o efeito nas garantias, a evidência e os custos.

#### Utilização de IA generativa

Podem usar ferramentas de IA generativa para apoiar a aprendizagem, a investigação, a programação, a revisão de código e a documentação. A responsabilidade pela correção, segurança e originalidade do trabalho pertence ao grupo.

Incluam no relatório uma declaração que indique se utilizaram estas ferramentas. Se as utilizaram, identifiquem as contribuições principais e a forma como verificaram os resultados e testaram o código. Cada estudante deve conseguir explicar o código entregue, justificar decisões criptográficas e analisar o efeito de alterações ao protocolo. Essa compreensão é avaliada na defesa individual.

#### Avaliação

A classificação do projeto, tem os pesos indicados abaixo, numa escala de 0 a 20 valores.

Critério de avaliação | Peso | Evidência para classificação plena  
---|---|---  
**Conceção e modelo de ameaça** | 25% | Pressupostos precisos para A1–A6, escolhas justificadas e garantias coerentes com as capacidades de cada adversário.  
**Protótipo funcional** | 25% | RF1–RF8 demonstráveis com três nós. Instalação e execução reproduzíveis.  
**Correção criptográfica** | 20% | RS1–RS12 sustentados pela especificação e pelo código, incluindo autenticação, proteção das sessões encerradas, gestão de nonces e validação de mensagens.  
**Experimentação e análise** | 15% | D1–D8 reproduzíveis, interpretação dos resultados e análise dos limites das garantias.  
**Especificação e comunicação** | 15% | Especificação suficiente para interoperabilidade, relatório claro e demonstração coerente com a evidência.  
  
De acordo com a ficha de unidade curricular (FUC), este projeto tem um peso de 30% na nota final. A apresentação e discussão do trabalho tem um peso de 10% na nota final.

Nível | Aplicação a cada critério de grupo e individual  
---|---  
**Pleno (18–20)** | Cumprimento sólido e completo, com decisões justificadas e evidência coerente.  
**Bom (14–17)** | Cumprimento substancial, com lacunas localizadas e garantias principais sustentadas.  
**Suficiente (10–13)** | Cumprimento parcial com evidência mínima verificável e limitações relevantes.  
**Insuficiente (0–9)** | Falhas centrais, evidência insuficiente ou incapacidade de justificar as garantias invocadas.  
  
A implementação de primitivas próprias ou a utilização de uma biblioteca que implemente o protocolo completo pode levar a zero em correção criptográfica. Extensões validadas podem acrescentar até 2 valores à nota de grupo, até ao máximo de 20, se a parte obrigatória estiver completa.

#### Referências

* Materiais da UC.
* Ataque Sybil. (n.d.). Binance Academy. Retrieved December 3, 2026, from <https://www.binance.com/pt-BR/academy/glossary/sybil-attack>
* Ataque Sybil. (2026). In Wikipédia, a enciclopédia livre. [https://pt.wikipedia.org/w/index.php?title=Ataque_Sybil&oldid=73213530](https://pt.wikipedia.org/w/index.php?title=Ataque_Sybil&oldid=73213530)
* Biryukov, A., Dinu, D., Khovratovich, D., & Josefsson, S. (2021). _Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications_ (Request for Comments RFC 9106). Internet Engineering Task Force. <https://doi.org/10.17487/RFC9106>
* Boyd, C., Mathuria, A., & Stebila, D. (2020). _Protocols for Authentication and Key Establishment_. Springer. <https://doi.org/10.1007/978-3-662-58146-9>
* Eclipse Attack | MITRE AADAPT™. (n.d.). Retrieved December 3, 2026, from <https://aadapt.mitre.org/techniques/ADT3006/>
* I2P - The Invisible Internet Project | EN. (n.d.). Retrieved December 3, 2026, from <https://i2p.net/en/>
* Josefsson, S., & Liusvaara, I. (2017). _Edwards-Curve Digital Signature Algorithm (EdDSA)_ (Request for Comments RFC 8032). Internet Engineering Task Force. <https://doi.org/10.17487/RFC8032>
* Krawczyk, H., & Eronen, P. (2010). _HMAC-based Extract-and-Expand Key Derivation Function (HKDF)_ (Request for Comments RFC 5869). Internet Engineering Task Force. <https://doi.org/10.17487/RFC5869>
* Langley, A., Hamburg, M., & Turner, S. (2016). _Elliptic Curves for Security_ (Request for Comments RFC 7748). Internet Engineering Task Force. <https://doi.org/10.17487/RFC7748>
* Nir, Y., & Langley, A. (2018). _ChaCha20 and Poly1305 for IETF Protocols_ (Request for Comments RFC 8439). Internet Engineering Task Force. <https://doi.org/10.17487/RFC8439>
* Specifications >> The X3DH Key Agreement Protocol. (n.d.). Signal Messenger. Retrieved December 3, 2026, from <https://signal.org/docs/specifications/x3dh/>
* The Noise Protocol Framework. (n.d.). Retrieved December 3, 2026, from <https://noiseprotocol.org/noise.html>
* Unger, N., Dechand, S., Bonneau, J., Fahl, S., Perl, H., Goldberg, I., & Smith, M. (2015). SoK: Secure Messaging. _2015 IEEE Symposium on Security and Privacy_ , 232–249. <https://doi.org/10.1109/SP.2015.22>
* What Is an Eclipse Attack? (n.d.). Binance Academy. Retrieved December 3, 2026, from <https://www.binance.com/en/academy/articles/what-is-an-eclipse-attack>

## Grupo 3

| Nome | N.º de aluno |
|---|---|
| Bruna Filipa Ferreira Marcelino | 144629 |
| Henrique Jorge Custódio Brites | 142604 |
| Tomás Miguel Cunha Manarte | 122090 |
| João Paulo de Souza Oliveira | 144123 |
