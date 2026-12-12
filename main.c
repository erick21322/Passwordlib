/**
 * @file main.c
 * @brief Programa de menu para gerar, validar e guardar senhas.
 *
 * Opções do menu:
 *  -# Gerar uma senha aleatória
 *  -# Gerar várias senhas e escolher uma
 *  -# Mostrar a senha guardada
 *  -# Validar a senha guardada
 *  -# Validar uma senha digitada
 *  -# Excluir a senha guardada
 *  -# Sair (grava o hash da senha guardada)
 *
 * @note Compile com a biblioteca de matemática:
 *       `gcc main.c passwordlib.c -o senhas -lm`
 */

#include "passwordlib.h"
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <ctype.h>
#include <time.h>
#include <string.h>

//
/**
 * @brief Lê um número inteiro digitado pelo usuário.
 *
 * Lê a linha como texto e só depois converte, para não travar quando o
 * usuário digita letras. Repete até receber um número.
 *
 * @param[in] msg Mensagem exibida antes da leitura.
 * @return O número lido, ou 0 se a entrada acabar (EOF).
 */
static int ler_int(const char *msg){

    char linha[32]; // Lê como texto primeiro, para não travar com letras
    int valor;

    while(1){

        printf("%s", msg);
        if(fgets(linha, sizeof(linha), stdin) == NULL){ return 0; }
        if(sscanf(linha, "%d", &valor) == 1){ return valor; } // Conseguiu ler 1 número
        printf("Escolha uma opção válida: \n");
    }

}

/**
 * @brief Espera o usuário apertar Enter.
 *
 * Usada antes de limpar a tela, para dar tempo de ler a mensagem.
 */
void pausar(void){

    printf("Pressione Enter para continuar...\n");
    getchar();

}

/**
 * @brief Função principal: mostra o menu e executa a opção escolhida.
 *
 * Ao sair, grava o hash da senha guardada (se houver) e libera a lista
 * de senhas.
 *
 * @return 0 ao terminar normalmente.
 */
int main(){

    srand((unsigned) time(NULL)); // Semente do rand(): muda a cada segundo

    char senha[TAM_MAX + 1] = "";          // Senha principal ("" = nenhuma guardada)
    struct list historico = {NULL, 0};     // Lista das senhas geradas pela opção 2

    char senha_digitada[TAM_MAX + 1] = ""; // Buffer da senha digitada (opção 5)

    // Quais caracteres usar: {maiusculas, minusculas, digitos, simbolos}. 1 = usar, 0 = não usar
    OpcoesSenha op = {1, 1, 1, 1};

    int opcao;

    do{

        printf("\033[H\033[2J"); // Limpa a tela (códigos ANSI)

        int tam = 0; int tam_min = 0;
        char conf[8]; // Resposta S/N das confirmações

        printf("---------------\033[33mMENU\033[0m---------------\n"
        "1 - Gerar senha aleatória\n"
        "2 - Gerar varias senhas aleatórias\n"
        "3 - Mostrar senha\n"
        "4 - Validar senha aleatória\n"
        "5 - Validar senha digitada\n"
        "6 - \033[31mExcluir senha\033[0m\n"
        "0 - Sair\n"
        "----------------------------------\n");

        opcao = ler_int("Escolha uma opção: ");

        // Repete até a opção estar entre 0 e 6
        while(opcao > 6 || opcao < 0){
            opcao = ler_int("Escolha uma opção: ");
        }

        switch(opcao){

            // Opção 1: gera uma senha e guarda em 'senha'
            case 1:

                tam = ler_int("Digite o tamanho da senha: ");

                // 4 é o mínimo porque há 4 tipos de caractere; TAM_MAX evita estourar o buffer
                while(tam < 4 || tam > TAM_MAX){

                    printf("Tamanho inválido (use de 4 a %d)\n", TAM_MAX);
                    tam = ler_int("Digite o tamanho da senha: ");

                }

                if(senha_gerar(senha, tam, op)){

                    // Entropia estimada em bits e a classificação correspondente
                    double entropia = calcular_entropia(tam, op);

                    printf("Senha gerada: \033[32m%s\033[0m\n", senha);

                    printf("\033[33mSenha %s\033[0m\n", classificar_forca(entropia));

                    printf("Guarde a senha por segurança.\n");


                }else{
                    printf("Configuração inválida\n");
                }

                pausar();
                break;

                // Opção 2: gera várias senhas, lista e deixa escolher uma
            case 2:{ // Chaves: permitem declarar variáveis dentro do case
                int qtd = 0;

                qtd = ler_int("Quantidade de senhas para ser gerada: ");

                tam = ler_int("Tamanho das senhas: ");

                // Mesma validação do case 1
                while(tam < 4 || tam > TAM_MAX){

                    printf("Tamanho inválido (use de 4 a %d)\n", TAM_MAX);
                    tam = ler_int("Tamanho das senhas: ");

                }

                // A quantidade precisa ser maior que zero
                while(qtd <= 0){

                    qtd = ler_int("Quantidade de senhas para ser gerada: ");

                }

                printf("\nEscolha uma senha a seguir: \n");

                list_free(&historico); // Descarta a lista anterior

                // Gera em 'temp' (e não em 'senha') para não apagar a senha
                // guardada caso o usuário escolha 0 (nenhuma)
                char temp[TAM_MAX + 1];
                for(int i = 0; i < qtd; i++){

                    if(senha_gerar(temp, tam, op)){
                        list_insert(&historico, temp); // Copia 'temp' para um novo nó
                    }

                }

                list_print(&historico);

                // Todas têm o mesmo tamanho e opções, então a força é igual para todas
                double entropia = calcular_entropia(tam, op);

                printf("Força de todas: \033[33m%s\033[0m\n", classificar_forca(entropia));

                int escolha = ler_int("\nQual senha deseja salvar? (0 para nenhuma): ");

                // Retorna NULL se a escolha for 0 ou estiver fora da lista
                struct Senhas *n = lista_buscar(&historico, escolha);

                if(n != NULL){

                    strcpy(senha, n -> senha); // Copia a escolhida para a senha principal
                    printf("Senha %d guardada.\n", escolha);
                }

                pausar();
                break;
            }

            // Opção 3: mostra a senha guardada
            case 3:
                if(senha[0] == '\0'){ // String vazia = nenhuma senha guardada
                    printf("Nenhuma senha gerada!\n");
                    pausar();
                    break;
                }
                printf("Senha: \033[32m%s\033[0m\n", senha);
                pausar();
                break;

                // Opção 4: valida a senha guardada
            case 4:

                if(strlen(senha) == 0){
                    printf("Nenhuma senha gerada!\n");
                    pausar();
                    break;
                }

                tam_min = ler_int("Digite o tamanho minimo da senha: ");

                // senha_validar retorna 1 (válida) ou 0 (inválida)
                printf("Válida: %s\n", senha_validar(senha, tam_min) ? "Sim" : "Não");

                pausar();

                break;

                // Opção 5: valida a senha digitada e pode guardá-la
            case 5:{
                tam_min = ler_int("Digite o tamanho minimo da senha: ");

                printf("Digite a senha: ");
                fgets(senha_digitada, sizeof(senha_digitada), stdin);

                // strcspn conta os caracteres antes do '\n' (ou o tamanho total, se não houver '\n').
                // Esse valor é o índice onde gravamos '\0', removendo o '\n' do final.
                // String vazia (só Enter): o índice é 0 e senha_digitada[0] vira '\0'.
                senha_digitada[strcspn(senha_digitada, "\n")] = '\0';

                // Máscara de falhas: 0 = válida
                int falhas = senha_digitada_validar(senha_digitada, tam_min);

                // Mostra os problemas e pede de novo até a senha ficar válida
                while(falhas != 0){
                    mostrar_falhas(falhas);
                    printf("Digite a senha novamente: ");
                    fgets(senha_digitada, sizeof(senha_digitada), stdin);
                    senha_digitada[strcspn(senha_digitada, "\n")] = '\0';
                    falhas = senha_digitada_validar(senha_digitada, tam_min);
                }

                // Aqui a senha já é válida (saiu do while com falhas == 0)
                if(falhas == 0){

                    printf("Deseja salvar a senha?[S/N] ");
                    fgets(conf, sizeof(conf), stdin);

                    // tolower aceita 's' e 'S'
                    if(tolower((unsigned char) conf[0]) == 's'){

                        strcpy(senha, senha_digitada);

                        printf("Senha salva!\n");
                        printf("\033[41mSE GERAR UMA SENHA ALEATÓRIA A SENHA SALVA SERÁ SUBSTITUÍDA!\033[0m\n");

                    }
                }

                // Apaga a senha digitada da memória
                memset(senha_digitada, 0, sizeof(senha_digitada));

                pausar();

                break;
            }

            // Opção 6: exclui a senha guardada
            case 6:
                if(senha[0] == '\0'){
                    printf("Nenhuma senha gerada!\n");
                    pausar();
                    break;
                }

                printf("Tem certeza que quer excluir a senha? [S/N]\n");
                fgets(conf, sizeof(conf), stdin);

                if(tolower((unsigned char) conf[0]) == 's'){
                    printf("Excluindo...\n");

                    // sizeof(senha) vale o tamanho do array inteiro, pois 'senha' é array e não ponteiro
                    memset(senha, 0, sizeof(senha));
                    sleep(2);
                }

                break;
        }

    }while(opcao != 0);


    printf("Saindo...\n");
    sleep(1);

    // Ao sair, grava o hash da senha guardada (se houver)
    if(senha[0] != '\0'){
        salvar_hash(senha);
    }

    // Libera todos os nós da lista (evita vazamento de memória)
    list_free(&historico);

    printf("\033[H\033[2J");

    return 0;
}
