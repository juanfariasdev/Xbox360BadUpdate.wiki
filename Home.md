## 1. Diminuir Overhead de Flush e Thrash de Cache  
Cada iteração do ataque e cada cálculo de ciphertext fazem uso intensivo de flushes de cache e trashes de L2.  
- **Reduza o tamanho e frequência do “thrash” de L2**: em vez de usar 256 KB e travar dois caminhos completos, experimente reservar e encher apenas 128 KB ou 64 KB por vez. Isso diminui a janela de timeout no XLockL2 e acelera cada chamada.  
- **Agrupe flushes de cache**: ao invés de chamar `KeFlushCacheRange` individualmente para cada região de 0x80 bytes, agrupe múltiplos endereços adjacentes em uma única chamada maior, reduzindo número de syscalls e invalidações de TLB.  

## 2. Ajustar Parâmetros de Temporização (delayCount e writeCount)  
O loop de corrida depende de dois contadores estáticos (`delayCount = 1 500 000`, `writeCount = 100 000`):  
- **Calibre empiricamente** valores menores: diminua progressivamente `delayCount` até encontrar o mínimo que ainda garante confiabilidade na detecção do bloco 14.  
- **Reduza `writeCount`** para o menor valor que mantém a taxa de acertos, limitando número de writes desnecessárias.  

## 3. Paralelismo e Core Affinity  
Atualmente há apenas duas threads principais (o worker e o loop de overwrite).  
- **Distribua o loop de overwrite em múltiplas threads** em cores diferentes, cada uma cobrindo subconjuntos distintos dos índices de whitening. Isso reduz a latência até encontrar o momento certo para o bloco 14.  
- **Fixe afinidade de thread** de forma explícita logo no início, garantindo que threads críticas rodem sempre no mesmo core para minimizar migrações de contexto e flushes implícitos de cache.

## 4. Pré-computação e Bufferização  
- **Pré-gere a tabela de ciphertexts** (`canaries`, `replacements`, `replacements2`) fora do exploit para reduzir o trabalho em tempo real. Armazene-a em flash ou memória não volátil e carregue-a diretamente, eliminando todo o loop de geração.  
- **Bufferize leituras de arquivo**: carregue shellcode e update_data.bin uma única vez e reutilize ponteiros “limpos” sem chamadas repetidas a `ReadFile`.

## 5. Minimizar Syscalls de Hipervisor  
- Combine chamadas enfileirando múltiplas operações de escrita em um único syscall customizado (se suportado), ao invés de quatro chamadas a `HvxWriteByte` por cada `HvWriteULONG`.  
- Avalie a possibilidade de usar `HvxArbWriteSymcall` de forma mais agressiva para escrever blocos inteiros de 32 bits em um único dispatch.

## 6. Remover Overhead de Depuração  
- **Desative ou condicione** chamadas a `DbgPrint` e `SetLEDColor` em builds finais. Essas rotinas consomem tempo de CPU e busters de cache sem contribuir para o sucesso do exploit.  
