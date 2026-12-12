/**
 * @file passwordlib.c
 * @brief Implementação da biblioteca de senhas.
 *
 * A documentação das funções públicas está em passwordlib.h.
 */
//
#include "passwordlib.h"
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <stdio.h>
#include <ctype.h>
#include <time.h>
#include <math.h>

/** @name Conjuntos de caracteres usados na geração
 *  @{ */
#define MIN "abcdefghijklmnopqrstuvwxyz"  ///< Letras minúsculas.
#define MAI "ABCDEFGHIJKLMNOPQRSTUVWXYZ"  ///< Letras maiúsculas.
#define DIG "0123456789"                  ///< Dígitos.
#define SIM "!@#$%&*?-_+="                ///< Símbolos.
/** @} */

/** @name Flags de falha
 *  Cada flag ocupa um bit diferente da máscara, então várias podem estar
 *  ligadas ao mesmo tempo (usando o operador |).
 *  @{ */
#define SENHA_FALTA_MINUSCULA (1<<0)  ///< Não tem letra minúscula.
#define SENHA_FALTA_MAIUSCULA (1<<1)  ///< Não tem letra maiúscula.
#define SENHA_FALTA_DIGITO    (1<<2)  ///< Não tem dígito.
#define SENHA_FALTA_SIMBOLO   (1<<3)  ///< Não tem símbolo.
#define SENHA_MUITO_CURTA     (1<<4)  ///< Menor que o tamanho mínimo.
#define SENHA_TEM_ESPACO      (1<<5)  ///< Contém espaço em branco.
/** @} */

/* Funções "static" ficam privadas ao .c */

/**
 * @brief Devolve um caractere aleatório de um conjunto.
 *
 * `rand() % tamanho` dá um índice válido entre 0 e tamanho - 1.
 *
 * @param[in] conjunto String com os caracteres possíveis.
 * @return Um caractere sorteado de @p conjunto.
 */
static char sortear(const char *conjunto){

    return conjunto[rand() % strlen(conjunto)];

}

/**
 * @brief Embaralha os caracteres de uma string (algoritmo Fisher-Yates).
 *
 * Percorre de trás para frente, trocando cada posição com outra posição
 * aleatória entre 0 e a posição atual.
 *
 * @param[in,out] s Texto a embaralhar.
 * @param[in]     n Quantidade de caracteres a embaralhar.
 */
static void embaralhar (char *s, int n){

    for(int i = n - 1; i > 0; i--){

        int j = rand() % (i + 1); // Posição sorteada entre 0 e i
        char t = s[i];            // Troca s[i] com s[j]
        s[i] = s[j];
        s[j] = t;

    }

}

double calcular_entropia(int tamanho, OpcoesSenha op){

    int alfabeto = 0; // Quantidade de símbolos distintos que podem aparecer

    // Soma o tamanho de cada conjunto ligado (os valores batem com MIN, MAI, DIG e SIM)
    if(op.minusculas){ alfabeto += 26; }
    if(op.maiusculas){ alfabeto += 26; }
    if(op.digitos){ alfabeto += 10; }
    if(op.simbolos){ alfabeto += 12; }

    // Evita o log2(0), que é indefinido
    if(alfabeto == 0){ return 0; }

    // log2 vem de <math.h>; o (double) evita divisão/conversão inteira
    return tamanho * log2((double) alfabeto);
}

const char *classificar_forca(double entropia){

    if(entropia < 28){ return "Muito fraca"; }
    if(entropia < 36){ return "Fraca"; }
    if(entropia < 60){ return "Razoável"; }
    if(entropia < 128){ return "Forte"; }

    return "Muito forte"; // 128 bits ou mais

}

int senha_gerar(char *dest, int tam, OpcoesSenha op){

    char todos[128] = ""; // Junta os conjuntos ativos (74 chars + '\0' cabem em 128)
    int n = 0;            // Quantidade de tipos de caracteres ligados

    // Monta o conjunto geral e conta os tipos ativos
    if(op.minusculas){ strcat(todos, MIN); n++; }

    if(op.maiusculas){ strcat(todos, MAI); n++; }

    if(op.digitos){ strcat(todos, DIG); n++; }

    if(op.simbolos){ strcat(todos, SIM); n++; }

    /* Configuração inválida: nenhum tipo de caractere ligado, ou senha
     *      curta demais para conter um caractere de cada tipo */
    if(n == 0 || tam < n){ return 0; }

    int i = 0; // Posição atual em dest

    // Garante que ao menos 1 caractere de cada tipo esteja na senha
    if(op.minusculas){ dest[i++] = sortear(MIN); }

    if(op.maiusculas){ dest[i++] = sortear(MAI); }

    if(op.digitos){ dest[i++] = sortear(DIG); }

    if(op.simbolos){ dest[i++] = sortear(SIM); }

    // Preenche o restante das posições com caracteres de qualquer tipo ativo
    while(i < tam){ dest[i++] = sortear(todos); }

    dest[tam] = '\0';      // Termina a string
    embaralhar(dest, tam); // Embaralha, senão os tipos ficariam sempre nas primeiras posições

    return 1;

}

int senha_validar(const char *senha, int tam_minimo){

    // Contadores de cada tipo de caractere encontrado na senha
    int tem_min = 0, tem_mai = 0, tem_dig = 0, tem_sim = 0;
    int len = (int) strlen(senha);

    for(int i = 0; i < len; i++){

        // unsigned char evita comportamento indefinido nas funções do <ctype.h>
        unsigned char c = (unsigned char) senha[i];

        if(isspace(c)){ return 0; } // Se tiver espaço a senha é inválida

        // Classifica o caractere (else-if, pois cada caractere é de um tipo só)
        if(islower(c)){
            tem_min += 1;
        }else if(isupper(c)){
            tem_mai += 1;
        }else if(isdigit(c)){
            tem_dig += 1;
        }else if(ispunct(c)){
            tem_sim += 1;
        }

    }

    // Válida (1) só se atender ao tamanho mínimo e tiver os 4 tipos; senão (0)
    return len >= tam_minimo && tem_min && tem_mai && tem_dig && tem_sim;
}

int senha_digitada_validar(const char *senha, int tam_minimo){

    int tem_min = 0, tem_mai = 0, tem_dig = 0, tem_sim = 0;
    int falhas = 0; // Máscara de bits: cada bit ligado é um problema
    int len = (int) strlen(senha);

    for(int i = 0; i < len; i++){

        unsigned char c = (unsigned char) senha[i];

        // Se tiver espaço a função continua, mas registra a falha na máscara
        if(isspace(c)){ falhas |= SENHA_TEM_ESPACO; }

        // Conta cada tipo de caractere
        if(islower(c)){
            tem_min += 1;
        }else if(isupper(c)){
            tem_mai += 1;
        }else if(isdigit(c)){
            tem_dig += 1;
        }else if(ispunct(c)){
            tem_sim += 1;
        }
    }

    // Liga o bit de cada requisito não atendido
    if(!tem_min){ falhas |= SENHA_FALTA_MINUSCULA; }
    if(!tem_mai){ falhas |= SENHA_FALTA_MAIUSCULA; }
    if(!tem_dig){ falhas |= SENHA_FALTA_DIGITO; }
    if(!tem_sim){ falhas |= SENHA_FALTA_SIMBOLO; }
    if(len < tam_minimo){ falhas |= SENHA_MUITO_CURTA; }

    return falhas; // 0 = válida; diferente de 0 = inválida
}

void mostrar_falhas(int falhas){

    if(falhas == 0){
        printf("Válida\n");
    }else{
        printf("Inválida. Problemas encontrados:\n");

        // 'falhas & FLAG' é diferente de 0 só se o bit daquela FLAG estiver ligado
        if(falhas & SENHA_FALTA_MINUSCULA){ printf("Falta letra minuscula\n"); }
        if(falhas & SENHA_FALTA_MAIUSCULA){ printf("Falta letra maiuscula\n"); }
        if(falhas & SENHA_FALTA_DIGITO){ printf("Falta número\n"); }
        if(falhas & SENHA_FALTA_SIMBOLO){ printf("Falta símbolo\n"); }
        if(falhas & SENHA_MUITO_CURTA){ printf("Tamanho menor que o minimo\n"); }
        if(falhas & SENHA_TEM_ESPACO){ printf("Contém espaço\n"); }
    }

}

int salvar_hash(const char *senha){

    // "w" cria o arquivo ou apaga o conteúdo anterior
    FILE *file_password = fopen("Senhas_Geradas", "w");
    if(file_password == NULL){
        return 0; // Não conseguiu abrir o arquivo
    }

    // Valor inicial do hash no algoritmo DJB2 (simples de usar). CRÉDITOS: Daniel J. Bernstein
    uint64_t hash = 5381;
    int c;

    // Percorre a senha caractere por caractere até chegar no '\0'
    while((c = (unsigned char) *senha++)){
        hash = hash * 33 + c; // Multiplica por 33 e soma o código do caractere
    }

    // Grava o hash como número; PRIu64 é o formato correto para uint64_t
    if(fprintf(file_password, "%" PRIu64 "\n", hash) < 0){

        // Quando não salva o hash
        fclose(file_password);
        return 0;

    }

    fclose(file_password);
    return 1; // Quando salva o hash
}

int list_insert(struct list *l, const char *senha_str){

    // Aloca um novo nó na memória dinâmica (heap)
    struct Senhas *novo = malloc(sizeof(struct Senhas));
    if(novo == NULL){ return 0; } // Sem memória disponível

    // snprintf copia sem passar do tamanho do campo e sempre termina com '\0'
    snprintf(novo -> senha, sizeof(novo -> senha), "%s", senha_str);
    novo -> next = NULL; // Será o último, então não aponta para ninguém

    if(l->first == NULL){

        l->first = novo; // Lista vazia: o novo nó vira o primeiro

    }else{

        // Percorre até o último nó e liga o novo depois dele
        struct Senhas *p = l->first;
        while(p->next != NULL){
            p = p->next;
        }
        p -> next = novo;
    }

    l->n++; // Atualiza o contador de nós
    return 1;

}

void list_print(const struct list *l){

    int i = 0; // Contador da posição (começa em 0, mostrado como i+1)

    // Percorre a lista do primeiro ao último nó
    for(struct Senhas *p = l->first; p != NULL; p = p->next, i++){

        // \033[32m = texto verde; \033[0m = volta à cor normal
        printf("%d° - \033[32m%s\033[0m\n", i+1, p -> senha);

    }

}

struct Senhas *lista_buscar(const struct list *l, int indice){

    int i = 1; // A contagem começa em 1, igual ao que é mostrado ao usuário
    for(struct Senhas *p = l->first; p != NULL; p = (*p).next, i++){
        if(i == indice){ return p; } // Achou a posição pedida
    }

    return NULL; // Índice 0, negativo ou maior que a lista

}

void list_free(struct list *l){
    struct Senhas *p = l -> first;

    while(p != NULL){
        struct Senhas *prox = p -> next;       // Guarda o próximo ANTES de liberar o atual
        memset(p->senha, 0, sizeof(p->senha)); // Apaga a senha da memória
        free(p);
        p = prox;
    }

    // Deixa a lista pronta para ser reutilizada
    l -> first = NULL;
    l -> n = 0;
}
