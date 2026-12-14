#ifndef PASSWORDLIB_H
#define PASSWORDLIB_H

/*
 * Geração de senhas aleatórias e estimativa da sua força.
 */

/*
 * Verificação de requisitos e diagnóstico das falhas encontradas.
 */

/*
 * Lista simplesmente encadeada para guardar várias senhas geradas.
 */

/*
 * Gravação do hash da senha em arquivo.
 */

/*
 * Tamanho máximo da senha, sem contar o '\0' final.
 * Todo buffer que guarda uma senha deve ter `TAM_MAX + 1` posições.
 */
#define TAM_MAX 65

/*
 * Nó da lista encadeada: guarda uma senha e aponta para o próximo nó.
 */
struct Senhas{

  char senha[TAM_MAX + 1];  // Texto da senha (terminado em '\0').
  struct Senhas *next;      // Próximo nó (NULL no último).

};

/*
 * "Cabeça" da lista encadeada de senhas.
 * Aponta para o primeiro nó e conta quantos nós existem.
 */
struct list{

  struct Senhas *first;  // Primeiro nó (NULL = lista vazia).
  unsigned int n;        // Quantidade de nós na lista.

};

/*
 * Define quais tipos de caractere podem aparecer na senha gerada.
 * Cada campo vale 1 (usar) ou 0 (não usar).
 */
typedef struct{

  int maiusculas;  // 1 = usar letras maiúsculas.
  int minusculas;  // 1 = usar letras minúsculas.
  int digitos;     // 1 = usar dígitos.
  int simbolos;    // 1 = usar símbolos.

}OpcoesSenha;

/*
 * Estima a entropia de uma senha aleatória.
 * Calcula `tamanho * log2(tamanho do alfabeto)`, em que o alfabeto é a
 * soma dos conjuntos ligados em op (26 minúsculas, 26 maiúsculas,
 * 10 dígitos e 12 símbolos).
 * Parâmetro tamanho: Quantidade de caracteres da senha.
 * Parâmetro op: Tipos de caractere usados na geração.
 * Retorno: Entropia estimada em bits, ou 0 se nenhum tipo estiver ligado.
 * Observação: É uma estimativa: supõe sorteio totalmente livre. Como
 * senha_gerar() força 1 caractere de cada tipo, a entropia real é
 * um pouco menor.
 * Atenção: Não use para senhas digitadas por pessoas, pois elas não
 * escolhem os caracteres de forma aleatória.
 */
double calcular_entropia(int tamanho, OpcoesSenha op);

/*
 * Converte a entropia em uma classificação de força em texto.
 * | Entropia (bits) | Classificação |
 * |-----------------|---------------|
 * | menor que 28    | Muito fraca   |
 * | menor que 36    | Fraca         |
 * | menor que 60    | Razoável      |
 * | menor que 128   | Forte         |
 * | 128 ou mais     | Muito forte   |
 * Parâmetro entropia: Valor em bits, normalmente de calcular_entropia().
 * Retorno: Literal de string com a classificação (não precisa de free()).
 */
const char *classificar_forca(double entropia);

/*
 * Gera uma senha aleatória.
 * A senha contém ao menos 1 caractere de cada tipo ligado em op e
 * é embaralhada no final.
 * Parâmetro dest: Buffer onde a senha será gravada. Precisa ter espaço
 * para `tam + 1` caracteres.
 * Parâmetro tam: Tamanho desejado da senha (sem contar o '\0').
 * Parâmetro op: Tipos de caractere permitidos.
 * Retorno: 1 em sucesso; 0 se a configuração for inválida (nenhum tipo
 * ligado, ou tam menor que a quantidade de tipos ligados).
 * Atenção: A função não conhece o tamanho de dest. Quem chama deve
 * garantir que `tam <= TAM_MAX`.
 */
int senha_gerar(char *dest, int tam, OpcoesSenha op);

/*
 * Verifica se uma senha atende aos requisitos.
 * Exige tamanho mínimo, ao menos uma minúscula, uma maiúscula, um dígito
 * e um símbolo, e nenhum espaço.
 * Parâmetro senha: Senha a validar (string terminada em '\0').
 * Parâmetro tam_minimo: Tamanho mínimo aceito.
 * Retorno: 1 se a senha for válida; 0 caso contrário.
 * Observação: Não informa o motivo da falha. Para isso use
 * senha_digitada_validar().
 */
int senha_validar(const char *senha, int tam_minimo);

/*
 * Valida uma senha e informa todos os problemas encontrados.
 * Parâmetro senha: Senha a validar (string terminada em '\0').
 * Parâmetro tam_minimo: Tamanho mínimo aceito.
 * Retorno: 0 se a senha for válida; senão, uma máscara de bits em que cada
 * bit ligado representa um problema. Use mostrar_falhas() para
 * exibi-los.
 */
int senha_digitada_validar(const char *senha, int tam_minimo);

/*
 * Imprime na tela os problemas indicados pela máscara de falhas.
 * Parâmetro falhas: Máscara retornada por senha_digitada_validar().
 */
void mostrar_falhas(int falhas);

/*
 * Calcula um hash simples (DJB2) da senha e grava em arquivo.
 * O hash é gravado no arquivo "Senhas_Geradas". O conteúdo anterior do
 * arquivo é apagado.
 * Parâmetro senha: Senha cujo hash será gravado.
 * Retorno: 1 em sucesso; 0 em erro (arquivo não abriu ou falha na escrita).
 * Observação: O DJB2 não é um hash seguro para senhas e não usa salt.
 * Serve apenas para fins didáticos.
 */
int salvar_hash(const char *senha);

/*
 * Insere uma cópia da senha no final da lista.
 * Aloca um novo nó com malloc(). A memória é liberada por list_free().
 * Parâmetro l: Lista que receberá a senha.
 * Parâmetro senha_str: Senha a copiar.
 * Retorno: 1 em sucesso; 0 se faltar memória.
 */
int list_insert(struct list *l, const char *senha_str);

/*
 * Imprime a lista numerada (1°, 2°, ..., n°).
 * Usada pela opção 2 do menu.
 * Parâmetro l: Lista a imprimir.
 */
void list_print(const struct list *l);

/*
 * Procura o nó que está em uma determinada posição.
 * Parâmetro l: Lista onde procurar.
 * Parâmetro indice: Posição desejada (a contagem começa em 1).
 * Retorno: Ponteiro para o nó, ou NULL se a posição não existir.
 */
struct Senhas *lista_buscar(const struct list *l, int indice);

/*
 * Apaga as senhas da memória e libera todos os nós da lista.
 * Depois da chamada a lista fica vazia e pode ser reutilizada.
 * Parâmetro l: Lista a liberar.
 */
void list_free(struct list *l);

#endif
