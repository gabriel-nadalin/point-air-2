# Tentativa de invasão ao terminal de pagamento MP35S: processo, falha e lições

## Objetivo

O alvo era um terminal de pagamento Gertec MP35S (Mercado Pago Point Air 2), um dispositivo da família MediaTek MT6739/MT8765. O objetivo era obter acesso de baixo nível ao aparelho — especificamente, entrar no modo BootROM (BROM) da MediaTek, extrair ou modificar a flash e, como caminho secundário, executar o firmware do fabricante em um emulador para observar e testar seu fluxo de inicialização e de pagamento.

A tentativa não teve sucesso. Este relatório descreve o que foi tentado, o que a investigação encontrou e por que as defesas resistiram.

## Reconhecimento inicial e tentativas pela USB

Colocando o terminal em modo preloader, a USB expunha um dispositivo com ID `0e8d:2000`. O handshake do protocolo preloader da MediaTek funcionava, mas a maioria das operações úteis não:

- Leituras e escritas de memória eram rejeitadas pelo bloqueio criptográfico do preloader.
- O envio de um download agent (DA) genérico da MediaTek, como o usado pelo `mtkclient`, falhava com `0x7024` (`DAA_SIG_VERIFY_FAILED`).
- Os modos de crash e recuperação do `mtkclient` falhavam na mesma verificação de DA ou faziam o preloader resetar e reenumerar novamente como `0e8d:2000`.
- A interface USB do BROM, `0e8d:0003` — aquela de que o exploit de BROM do `mtkclient` precisa — nunca aparecia.

Nesse estágio, a hipótese era que o aparelho só era alcançável pelo preloader, e que o preloader aceitava apenas um download agent assinado pelo fabricante. Nenhum estava disponível.

## A comparação útil: uma unidade mais antiga

Uma segunda unidade, mais antiga, do mesmo modelo estava disponível. Nela, o caminho padrão do BROM era alcançável, e o `mtkclient` conseguia capturá-lo e executar seu exploit de BROM. Comparar os dois aparelhos acabou sendo a chave de toda a investigação.

Foram comparados dumps da partição boot1 da unidade antiga e da unidade atual. A lógica de verificação de DA, de panic e de recuperação do preloader era efetivamente a mesma nos dois. A diferença relevante estava no cabeçalho assinado do preloader:

- Unidade antiga: a palavra do cabeçalho `BROM_SEC_CFG` no offset `+0x2C` contém `0x00000000`.
- Unidade atual: a mesma palavra contém `0xC975E033`.

O BootROM lê essa palavra antes de oferecer o modo de download por UART ou USB. Se a palavra for igual a `0xC975E033`, o BootROM pula os dois caminhos de download e salta direto para o preloader. Se não for, o código normal de download é executado e o aparelho pode expor `0e8d:0003`.

Isso explica as duas observações:

- Na unidade antiga o valor é zero, então o BootROM abre o modo de download USB. O procedimento de retirada da bateria captura o BootROM ali. A configuração de segurança do BROM tem SLA/DAA desligados, então o exploit do `mtkclient` funciona.
- Na unidade atual o valor coincide, então o BootROM nunca expõe a interface de download. O preloader roda em seu lugar e só oferece `0e8d:2000`, onde a verificação de assinatura do DA rejeita o agente genérico e o aparelho entra em um ciclo de reset e reenumeração.

A diferença não é um fuse de hardware. O registrador de fuse/strap relevante foi lido na unidade atual e estava limpo. Também não é um caminho de código diferente no preloader: a lógica de DA, panic e recuperação do preloader é a mesma. A build mais nova simplesmente carrega um ajuste assinado no cabeçalho que manda o BootROM desabilitar seu próprio modo de download.

## Por que os contornos óbvios falharam

Várias formas possíveis de contornar o bloqueio foram examinadas e descartadas:

- **Test points, combinações de teclas e pedidos de reboot-para-download** são verificados depois da decisão de pular do BootROM. Quando esses sinais são examinados, o BootROM já passou o controle ao preloader.
- **A rotina de force-BROM do preloader** poderia remover o cabeçalho e restaurar a janela de download, mas não pode ser acionada pela USB. Em modo preloader, o host só consegue escrever em um conjunto muito pequeno de registradores, nenhum dos quais provoca a falha necessária para chegar a essa rotina.
- **Modificar a palavra do cabeçalho na imagem mais nova** é bloqueado pelo secure boot: a assinatura do preloader cobre o cabeçalho, então a imagem modificada é rejeitada.
- **Um download agent assinado pelo fabricante** satisfaria o preloader, mas nenhum está disponível; a chave de assinatura está com o fabricante.

Assim, as máquinas antigas eram hackeáveis porque seu firmware deixava a interface de download do BootROM habilitada e as próprias proteções de exploit do BROM estavam desligadas. A máquina mais nova fecha essa interface por meio de um valor de configuração assinado, mantendo o preloader protegido pela verificação de assinatura do fabricante.

## A tentativa de emulação

Em paralelo, o firmware extraído foi inicializado em uma máquina QEMU personalizada para o MP35S, com o kernel, a device tree e o initrd originais, além de um adaptador Wi-Fi virtual. Esse caminho foi uma tentativa de estudar e exercitar o aplicativo do fabricante sem precisar de acesso ao BROM.

O emulador iniciou. Foram necessários ajustes para passar por várias verificações de software:

- O gerenciador de aplicativos se recusava a iniciar o app do fabricante por causa de uma verificação de integridade; contornar essa verificação no emulador permitiu que ele iniciasse.
- O app faz uma verificação de identificador de chave/KCV na inicialização; como o emulador não tem processador seguro, isso precisou ser simulado para que a interface avançasse.
- O relógio do guest começava no passado, causando falhas de certificado TLS; ajustar a data corrigiu a requisição de atualização.
- O caminho de login tentava derivar uma chave de trabalho usando o processador seguro; stubs locais permitiram que o app gerasse um QR code sintético e chegasse à tela de login/QR.
- O adaptador Wi-Fi virtual conseguia se associar ao ponto de acesso emulado, mas o serviço de Wi-Fi do framework Android não estava rodando, então partes da abstração de Wi-Fi do app ainda reportavam "Wi-Fi não aberto".

A emulação acabou falhando na mesma fronteira geral do aparelho real: depois do estágio de rede/verificações, o app do fabricante crashava no estado de checks, e o menu principal e o fluxo de venda não podiam ser alcançados. O crash está ligado a estado de runtime específico do terminal (os dados decifrados de registro/layout) que não estão presentes no dump da flash. Mesmo que esse estado fosse reparado, o fluxo de pagamento exige chaves e operações de assinatura do processador seguro, que o QEMU não emula. Um QR code gerado pelo app modificado é, portanto, apenas um artefato local; ele não autentica no Mercado Pago, e uma transação real não pode ser assinada.

Tentativas de inspecionar o processo do app em execução via gdb e adb também falharam: o gdbstub não enxergava o app de 32 bits, e o adbd nunca produziu um listener alcançável no guest.

## Por que a invasão falhou

A falha não foi causada pela ausência de uma ferramenta específica; ela veio de várias camadas de proteção:

1. **Cadeia de boot assinada.** O preloader é assinado, e a assinatura cobre o cabeçalho, então o patch de software fácil é rejeitado.
2. **Configuração assinada do preloader.** Nas unidades mais novas, o cabeçalho assinado manda o BootROM pular seu próprio modo de download por completo.
3. **Verificação de DA no preloader.** Quando o preloader é alcançável, ele só aceita um download agent assinado pelo fabricante (RSA-2048 com uma camada de verificação personalizada). Agentes genéricos da MediaTek falham com `0x7024`.
4. **Acesso de depuração protegido por criptografia.** Os comandos de leitura/escrita do preloader são bloqueados, então o host não consegue simplesmente ler a memória ou alterar estado de runtime.
5. **Segredos e estado de runtime por terminal.** O processador seguro guarda chaves que não estão no dump da flash, e o estado de registro/layout do app é gerado ou decifrado no aparelho. A emulação não consegue recriar isso apenas com o dump.

A diferença arquitetural principal entre as máquinas antigas e novas é o interruptor de skip do BootROM no cabeçalho do preloader. O firmware antigo deixava o caminho padrão de download do BROM disponível, e as mitigações de exploit do BROM estavam desligadas, então o `mtkclient` conseguia assumir o controle quando o aparelho entrava em modo BROM. O firmware novo habilita o skip, então o BootROM nunca oferece essa interface; a única superfície USB restante é o preloader, que exige um DA assinado pelo fabricante. Essa é uma mudança deliberada de endurecimento de segurança, não um bug acidental.

## Conclusão

A investigação explicou com sucesso por que as unidades MP35S antigas eram hackeáveis e por que a atual não é. Na unidade antiga, a interface de download do BootROM está aberta e o exploit do BROM se aplica. Na unidade atual, um cabeçalho assinado do preloader faz o BootROM pular essa interface antes de qualquer interação do host, e a verificação de download agent do próprio preloader bloqueia a rota alternativa. Sem um DA assinado pelo fabricante ou um primitivo de escrita físico (como ISP na eMMC) — e, para o próprio app, sem as chaves do processador seguro e o estado de runtime do terminal — o aparelho não pode ser hackeado pelas interfaces USB ou de software.

O trabalho de emulação reforçou a mesma conclusão por outro ângulo: modificar o app do fabricante permite chegar a uma tela inicial e a um QR local, mas as chaves ausentes do elemento seguro e o estado por terminal impedem o caminho real de inicialização/verificações e impedem qualquer operação de pagamento genuína. A fronteira não é uma única verificação de código que pode ser contornada; é a combinação de imposição de assinatura no boot com segredos respaldados por hardware que nunca estiveram incluídos no dump do firmware.
