/**
 * @file passwordlib.h
 * @brief Biblioteca para gerar, validar e guardar senhas.
 *
 * Reúne:
 *  - geração de senhas aleatórias;
 *  - validação (simples e com lista detalhada de problemas);
 *  - estimativa da força da senha (entropia);
 *  - uma lista encadeada para guardar várias senhas geradas;
 *  - gravação de um hash simples em arquivo.
 */
//
#ifndef PASSWORDLIB_H
#define PASSWORDLIB_H

/**
 * @defgroup geracao Geração de Senhas
 * @brief Geração de senhas aleatórias e estimativa da sua força.
 */

/**
 * @defgroup validacao Validação de Senhas
 * @brief Verificação de requisitos e diagnóstico das falhas encontradas.
 */

/**
 * @defgroup lista Lista Encadeada
 * @brief Lista simplesmente encadeada para guardar várias senhas geradas.
 */

/**
 * @defgroup armazenamento Armazenamento
 * @brief Gravação do hash da senha em arquivo.
 */

/**
 * @def TAM_MAX
 * @ingroup geracao
 * @brief Tamanho máximo da senha, sem contar o '\0' final.
 *
 * Todo buffer que guarda uma senha deve ter `TAM_MAX + 1` posições.
 */
#define TAM_MAX 65

/**
 * @struct Senhas
 * @ingroup lista
 * @brief Nó da lista encadeada: guarda uma senha e aponta para o próximo nó.
 */
struct Senhas{

  char senha[TAM_MAX + 1];  ///< Texto da senha (terminado em '\0').
  struct Senhas *next;      ///< Próximo nó (NULL no último).

};

/**
 * @struct list
 * @ingroup lista
 * @brief "Cabeça" da lista encadeada de senhas.
 *
 * Aponta para o primeiro nó e conta quantos nós existem.
 */
struct list{

  struct Senhas *first;  ///< Primeiro nó (NULL = lista vazia).
  unsigned int n;        ///< Quantidade de nós na lista.

};

/**
 * @ingroup geracao
 * @brief Define quais tipos de caractere podem aparecer na senha gerada.
 *
 * Cada campo vale 1 (usar) ou 0 (não usar).
 */
typedef struct{

  int maiusculas;  ///< 1 = usar letras maiúsculas.
  int minusculas;  ///< 1 = usar letras minúsculas.
  int digitos;     ///< 1 = usar dígitos.
  int simbolos;    ///< 1 = usar símbolos.

}OpcoesSenha;

/**
 * @ingroup geracao
 * @brief Estima a entropia de uma senha aleatória.
 *
 * Calcula `tamanho * log2(tamanho do alfabeto)`, em que o alfabeto é a
 * soma dos conjuntos ligados em @p op (26 minúsculas, 26 maiúsculas,
 * 10 dígitos e 12 símbolos).
 *
 * @param[in] tamanho Quantidade de caracteres da senha.
 * @param[in] op      Tipos de caractere usados na geração.
 * @return Entropia estimada em bits, ou 0 se nenhum tipo estiver ligado.
 *
 * @note É uma estimativa: supõe sorteio totalmente livre. Como
 *       senha_gerar() força 1 caractere de cada tipo, a entropia real é
 *       um pouco menor.
 * @warning Não use para senhas digitadas por pessoas, pois elas não
 *          escolhem os caracteres de forma aleatória.
 */
double calcular_entropia(int tamanho, OpcoesSenha op);

/**
 * @ingroup geracao
 * @brief Converte a entropia em uma classificação de força em texto.
 *
 * | Entropia (bits) | Classificação |
 * |-----------------|---------------|
 * | menor que 28    | Muito fraca   |
 * | menor que 36    | Fraca         |
 * | menor que 60    | Razoável      |
 * | menor que 128   | Forte         |
 * | 128 ou mais     | Muito forte   |
 *
 * @param[in] entropia Valor em bits, normalmente de calcular_entropia().
 * @return Literal de string com a classificação (não precisa de free()).
 */
const char *classificar_forca(double entropia);

/**
 * @ingroup geracao
 * @brief Gera uma senha aleatória.
 *
 * A senha contém ao menos 1 caractere de cada tipo ligado em @p op e
 * é embaralhada no final.
 *
 * @param[out] dest Buffer onde a senha será gravada. Precisa ter espaço
 *                  para `tam + 1` caracteres.
 * @param[in]  tam  Tamanho desejado da senha (sem contar o '\0').
 * @param[in]  op   Tipos de caractere permitidos.
 * @return 1 em sucesso; 0 se a configuração for inválida (nenhum tipo
 *         ligado, ou @p tam menor que a quantidade de tipos ligados).
 *
 * @warning A função não conhece o tamanho de @p dest. Quem chama deve
 *          garantir que `tam <= TAM_MAX`.
 */
int senha_gerar(char *dest, int tam, OpcoesSenha op);

/**
 * @ingroup validacao
 * @brief Verifica se uma senha atende aos requisitos.
 *
 * Exige tamanho mínimo, ao menos uma minúscula, uma maiúscula, um dígito
 * e um símbolo, e nenhum espaço.
 *
 * @param[in] senha      Senha a validar (string terminada em '\0').
 * @param[in] tam_minimo Tamanho mínimo aceito.
 * @return 1 se a senha for válida; 0 caso contrário.
 *
 * @note Não informa o motivo da falha. Para isso use
 *       senha_digitada_validar().
 */
int senha_validar(const char *senha, int tam_minimo);

/**
 * @ingroup validacao
 * @brief Valida uma senha e informa todos os problemas encontrados.
 *
 * @param[in] senha      Senha a validar (string terminada em '\0').
 * @param[in] tam_minimo Tamanho mínimo aceito.
 * @return 0 se a senha for válida; senão, uma máscara de bits em que cada
 *         bit ligado representa um problema. Use mostrar_falhas() para
 *         exibi-los.
 */
int senha_digitada_validar(const char *senha, int tam_minimo);

/**
 * @ingroup validacao
 * @brief Imprime na tela os problemas indicados pela máscara de falhas.
 *
 * @param[in] falhas Máscara retornada por senha_digitada_validar().
 */
void mostrar_falhas(int falhas);

/**
 * @ingroup armazenamento
 * @brief Calcula um hash simples (DJB2) da senha e grava em arquivo.
 *
 * O hash é gravado no arquivo "Senhas_Geradas". O conteúdo anterior do
 * arquivo é apagado.
 *
 * @param[in] senha Senha cujo hash será gravado.
 * @return 1 em sucesso; 0 em erro (arquivo não abriu ou falha na escrita).
 *
 * @note O DJB2 não é um hash seguro para senhas e não usa salt.
 *       Serve apenas para fins didáticos.
 */
int salvar_hash(const char *senha);

/**
 * @ingroup lista
 * @brief Insere uma cópia da senha no final da lista.
 *
 * Aloca um novo nó com malloc(). A memória é liberada por list_free().
 *
 * @param[in,out] l         Lista que receberá a senha.
 * @param[in]     senha_str Senha a copiar.
 * @return 1 em sucesso; 0 se faltar memória.
 */
int list_insert(struct list *l, const char *senha_str);

/**
 * @ingroup lista
 * @brief Imprime a lista numerada (1°, 2°, ..., n°).
 *
 * Usada pela opção 2 do menu.
 *
 * @param[in] l Lista a imprimir.
 */
void list_print(const struct list *l);

/**
 * @ingroup lista
 * @brief Procura o nó que está em uma determinada posição.
 *
 * @param[in] l      Lista onde procurar.
 * @param[in] indice Posição desejada (a contagem começa em 1).
 * @return Ponteiro para o nó, ou NULL se a posição não existir.
 */
struct Senhas *lista_buscar(const struct list *l, int indice);

/**
 * @ingroup lista
 * @brief Apaga as senhas da memória e libera todos os nós da lista.
 *
 * Depois da chamada a lista fica vazia e pode ser reutilizada.
 *
 * @param[in,out] l Lista a liberar.
 */
void list_free(struct list *l);

#endif
