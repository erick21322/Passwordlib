#ifndef PASSWORDLIB_H
#define PASSWORDLIB_H

/* Geração e análise de senhas. */

/* Validação de senhas. */

/* Lista de senhas geradas. */

/* Armazenamento do hash. */

/* Tamanho máximo da senha, sem contar o '\0'. */
#define TAM_MAX 65

/* Nó da lista: armazena uma senha e aponta para o próximo. */
struct Senhas{

  char senha[TAM_MAX + 1];  // Texto da senha (terminado em '\0').
  struct Senhas *next;      // Próximo nó (NULL no último).

};

/* Estrutura principal da lista de senhas. */
struct list{

  struct Senhas *first;  // Primeiro nó (NULL = lista vazia).
  unsigned int n;        // Quantidade de nós na lista.

};

/* Define os tipos de caracteres permitidos na geração. */
typedef struct{

  int maiusculas;  // 1 = usar letras maiúsculas.
  int minusculas;  // 1 = usar letras minúsculas.
  int digitos;     // 1 = usar dígitos.
  int simbolos;    // 1 = usar símbolos.

}OpcoesSenha;

/* Estima a entropia da senha em bits. */
double calcular_entropia(int tamanho, OpcoesSenha op);

/* Classifica a força da senha de acordo com sua entropia. */
const char *classificar_forca(double entropia);

/* Gera uma senha aleatória com os tipos de caracteres selecionados. */
int senha_gerar(char *dest, int tam, OpcoesSenha op);

/* Verifica se a senha atende aos requisitos mínimos. */
int senha_validar(const char *senha, int tam_minimo);

/* Valida a senha e retorna os problemas encontrados. */
int senha_digitada_validar(const char *senha, int tam_minimo);

/* Exibe os problemas encontrados na validação. */
void mostrar_falhas(int falhas);

/* Calcula o hash DJB2 da senha e grava o resultado em arquivo. */
int salvar_hash(const char *senha);

/* Insere uma cópia da senha no final da lista. */
int list_insert(struct list *l, const char *senha_str);

/* Exibe as senhas armazenadas na lista. */
void list_print(const struct list *l);

/* Busca uma senha pela posição na lista. */
struct Senhas *lista_buscar(const struct list *l, int indice);

/* Libera a memória ocupada pela lista e pelas senhas. */
void list_free(struct list *l);

#endif
