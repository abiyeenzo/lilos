#include "lilos.h"

/* Systeme de fichiers en RAM : table plate, donnees sur le heap. Chaque entree
 * porte son chemin complet sans / initial ("docs/notes.txt") ; un dossier est
 * une entree sans donnees. Chaque entree a un proprietaire et des droits
 * (lecture 4, ecriture 2) pour le proprietaire et pour les autres. Il faut la
 * lecture sur tous les dossiers traverses, et l'ecriture sur un dossier pour y
 * creer. root (uid 0) passe outre. Tout le monde peut creer a la racine. */

struct file {
    char     name[FS_PATH_MAX];
    uint8_t *data;
    uint32_t size, uid;
    uint8_t  mode;                  /* (proprietaire << 3) | autres */
    uint8_t  dir;
    int      used;
};

static struct file files[FS_MAX_FILES];
static char cwd[FS_PATH_MAX];
uint32_t fs_changes;

static int valid_char(char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
}

/* Chemin relatif au dossier courant (ou absolu) -> forme unique. "" est la racine. */
static int resolve(const char *in, char *out) {
    size_t len = 0;
    if (!*in) return 0;
    if (*in != '/') {
        len = strlen(cwd);
        memcpy(out, cwd, len);
    }
    while (*in) {
        size_t n = 0;
        if (*in == '/') { in++; continue; }
        while (in[n] && in[n] != '/') {
            if (!valid_char(in[n]) || ++n >= FS_NAME_MAX) return 0;
        }
        if (n == 2 && in[0] == '.' && in[1] == '.') {
            while (len && out[len - 1] != '/') len--;
            if (len) len--;
        } else if (n != 1 || in[0] != '.') {
            if (len + n + 2 > FS_PATH_MAX) return 0;
            if (len) out[len++] = '/';
            memcpy(out + len, in, n);
            len += n;
        }
        in += n;
    }
    out[len] = 0;
    return 1;
}

static struct file *find(const char *path) {
    for (int i = 0; i < FS_MAX_FILES; i++)
        if (files[i].used && !strcmp(files[i].name, path))
            return &files[i];
    return NULL;
}

static int may(const struct file *f, uint32_t uid, int want) {
    if (uid == 0) return 1;
    int bits = f->uid == uid ? (f->mode >> 3) & 7 : f->mode & 7;
    return (bits & want) == want;
}

/* Verifie chaque dossier traverse. *parent : dernier dossier, NULL a la racine. */
static int walk(const char *path, uint32_t uid, struct file **parent) {
    char part[FS_PATH_MAX];
    *parent = NULL;
    for (size_t i = 0; path[i]; i++) {
        if (path[i] == '/') {
            part[i] = 0;
            struct file *d = find(part);
            if (!d) return FS_ENOENT;
            if (!d->dir) return FS_ENOTDIR;
            if (!may(d, uid, 4)) return FS_EPERM;
            *parent = d;
        }
        part[i] = path[i];
    }
    return FS_OK;
}

static int lookup(const char *name, uint32_t uid, struct file **f) {
    char path[FS_PATH_MAX];
    struct file *parent;
    if (!resolve(name, path)) return FS_ENOENT;
    int r = walk(path, uid, &parent);
    if (r) return r;
    *f = find(path);
    return *f ? FS_OK : FS_ENOENT;
}

/* Place libre pour une nouvelle entree. */
static int new_entry(const struct file *parent, uint32_t uid, struct file **out) {
    struct file *f = NULL;
    int count = 0, own = 0;
    if (parent && !may(parent, uid, 2)) return FS_EPERM;
    for (int i = 0; i < FS_MAX_FILES; i++) {
        if (files[i].used) {
            count++;
            own += files[i].uid == uid;
        } else if (!f) {
            f = &files[i];
        }
    }
    if (!f) return FS_EFULL;
    /* un utilisateur ne doit pas pouvoir priver les autres, ni root, de fichiers */
    if (uid != 0 && (own >= FS_USER_FILES || count >= FS_MAX_FILES - FS_ROOT_FILES))
        return FS_EFULL;
    *out = f;
    return FS_OK;
}

static void drop(struct file *f) {
    kfree(f->data);
    memset(f, 0, sizeof(*f));
    fs_changes++;
}

int fs_write(const char *name, const void *data, uint32_t len, int append, uint32_t uid) {
    char path[FS_PATH_MAX];
    struct file *parent, *f;
    if (!resolve(name, path) || !path[0]) return FS_ENAME;
    int r = walk(path, uid, &parent);
    if (r) return r;
    if (len > FS_FILE_MAX) return FS_ETOOBIG;

    f = find(path);
    if (f && f->dir) return FS_EISDIR;
    if (f && !may(f, uid, 2)) return FS_EPERM;
    uint32_t old = f ? f->size : 0;
    uint32_t total = append ? old + len : len;
    if (total > FS_FILE_MAX) return FS_ETOOBIG;
    if (!f && (r = new_entry(parent, uid, &f))) return r;

    /* nouveau tampon d'abord : en cas d'echec l'ancien contenu reste intact */
    uint8_t *buf = kmalloc(total ? total : 1);
    if (!buf) return FS_ENOMEM;

    uint32_t keep = append ? old : 0;
    if (keep) memcpy(buf, f->data, keep);
    if (len) memcpy(buf + keep, data, len);

    if (f->used) {
        kfree(f->data);
    } else {
        f->uid = uid;
        f->mode = FS_MODE_DEFAULT;
        memcpy(f->name, path, sizeof(path));
    }
    f->data = buf;
    f->size = total;
    f->used = 1;
    fs_changes++;
    return FS_OK;
}

int fs_mkdir(const char *name, uint32_t uid) {
    char path[FS_PATH_MAX];
    struct file *parent, *f;
    if (!resolve(name, path) || !path[0]) return FS_ENAME;
    int r = walk(path, uid, &parent);
    if (r) return r;
    if (find(path)) return FS_EEXIST;
    if ((r = new_entry(parent, uid, &f))) return r;
    memcpy(f->name, path, sizeof(path));
    f->uid = uid;
    f->mode = FS_MODE_DEFAULT;
    f->dir = 1;
    f->used = 1;
    fs_changes++;
    return FS_OK;
}

/* Chemin d'un dossier que uid peut lire, sous sa forme unique. */
int fs_dir(const char *name, uint32_t uid, char *out) {
    struct file *f;
    if (!resolve(name, out)) return FS_ENOENT;
    if (!out[0]) return FS_OK;
    int r = lookup(name, uid, &f);
    if (r) return r;
    if (!f->dir) return FS_ENOTDIR;
    return may(f, uid, 4) ? FS_OK : FS_EPERM;
}

int fs_chdir(const char *name, uint32_t uid) {
    char path[FS_PATH_MAX];
    int r = fs_dir(name, uid, path);
    if (!r) memcpy(cwd, path, sizeof(cwd));
    return r;
}

const char *fs_cwd(void) { return cwd; }

void fs_set_cwd(const char *path) {
    strncpy(cwd, path, sizeof(cwd) - 1);
    cwd[sizeof(cwd) - 1] = 0;
}

/* Nom court si path est directement dans dir, NULL sinon. */
const char *fs_child(const char *dir, const char *path) {
    size_t n = strlen(dir);
    if (n) {
        for (size_t i = 0; i < n; i++)
            if (path[i] != dir[i]) return NULL;
        if (path[n] != '/') return NULL;
        path += n + 1;
    }
    for (const char *p = path; *p; p++)
        if (*p == '/') return NULL;
    return path;
}

int fs_read(const char *name, const uint8_t **data, uint32_t *len, uint32_t uid) {
    struct file *f;
    int r = lookup(name, uid, &f);
    if (r) return r;
    if (f->dir) return FS_EISDIR;
    if (!may(f, uid, 4)) return FS_EPERM;
    *data = f->data;
    *len = f->size;
    return FS_OK;
}

static int dir_empty(const struct file *d) {
    for (int i = 0; i < FS_MAX_FILES; i++)
        if (files[i].used && fs_child(d->name, files[i].name)) return 0;
    return 1;
}

int fs_remove(const char *name, uint32_t uid) {
    struct file *f;
    int r = lookup(name, uid, &f);
    if (r) return r;
    if (uid != 0 && f->uid != uid) return FS_EPERM;
    if (f->dir && !dir_empty(f)) return FS_ENOTEMPTY;
    drop(f);
    return FS_OK;
}

int fs_copy(const char *src, const char *dst, uint32_t uid) {
    const uint8_t *data;
    uint32_t len;
    int r = fs_read(src, &data, &len, uid);
    if (r) return r;
    return fs_write(dst, data, len, 0, uid);
}

int fs_chmod(const char *name, uint8_t mode, uint32_t uid) {
    struct file *f;
    int r = lookup(name, uid, &f);
    if (r) return r;
    if (uid != 0 && f->uid != uid) return FS_EPERM;
    f->mode = mode & 077;
    fs_changes++;
    return FS_OK;
}

int fs_chown(const char *name, uint32_t new_uid, uint32_t uid) {
    struct file *f;
    int r = lookup(name, uid, &f);
    if (r) return r;
    if (uid != 0) return FS_EPERM;
    f->uid = new_uid;
    fs_changes++;
    return FS_OK;
}

int fs_list(uint32_t index, struct fs_info *out) {
    for (int i = 0; i < FS_MAX_FILES; i++) {
        if (!files[i].used) continue;
        if (index-- == 0) {
            out->name = files[i].name;
            out->size = files[i].size;
            out->uid = files[i].uid;
            out->mode = files[i].mode;
            out->dir = files[i].dir;
            return 1;
        }
    }
    return 0;
}

/* Suppression de compte : ses fichiers, puis ses dossiers vides. Un dossier qui
 * contient encore des fichiers d'autres utilisateurs passe a root. */
void fs_remove_owned_by(uint32_t uid) {
    int again = 1;
    for (int i = 0; i < FS_MAX_FILES; i++)
        if (files[i].used && !files[i].dir && files[i].uid == uid) drop(&files[i]);
    while (again) {
        again = 0;
        for (int i = 0; i < FS_MAX_FILES; i++)
            if (files[i].used && files[i].uid == uid && dir_empty(&files[i])) {
                drop(&files[i]);
                again = 1;
            }
    }
    for (int i = 0; i < FS_MAX_FILES; i++)
        if (files[i].used && files[i].uid == uid) {
            files[i].uid = 0;
            fs_changes++;
        }
}

/* --- copie sur disque : nombre, puis pour chaque fichier nom, uid, droits, taille, donnees --- */

#define REC_HEAD (FS_PATH_MAX + 12)
#define REC_DIR  0100                   /* dans les droits : l'entree est un dossier */

uint32_t fs_export(uint8_t *out, uint32_t max) {
    uint32_t n = 0, at = 4;
    for (int i = 0; i < FS_MAX_FILES; i++) {
        const struct file *f = &files[i];
        if (!f->used || at + REC_HEAD + f->size > max) continue;
        uint32_t meta[3] = { f->uid, f->mode | (f->dir ? REC_DIR : 0u), f->size };
        memset(out + at, 0, FS_PATH_MAX);
        memcpy(out + at, f->name, strlen(f->name));
        memcpy(out + at + FS_PATH_MAX, meta, sizeof(meta));
        if (f->size) memcpy(out + at + REC_HEAD, f->data, f->size);
        at += REC_HEAD + f->size;
        n++;
    }
    memcpy(out, &n, 4);
    return at;
}

/* Remplace tous les fichiers. En cas d'erreur, aucun fichier n'est charge. */
int fs_import(const uint8_t *in, uint32_t len) {
    uint32_t n, at = 4;
    if (len < 4) return 0;
    memcpy(&n, in, 4);
    if (n > FS_MAX_FILES) return 0;

    for (int i = 0; i < FS_MAX_FILES; i++)
        if (files[i].used) kfree(files[i].data);
    memset(files, 0, sizeof(files));
    cwd[0] = 0;

    for (uint32_t i = 0; i < n; i++) {
        uint32_t meta[3];
        char name[FS_PATH_MAX], canon[FS_PATH_MAX];
        if (len - at < REC_HEAD) goto bad;
        memcpy(name, in + at, FS_PATH_MAX);
        memcpy(meta, in + at + FS_PATH_MAX, sizeof(meta));
        at += REC_HEAD;
        if (name[FS_PATH_MAX - 1] || !resolve(name, canon) || !canon[0] || strcmp(name, canon) ||
            find(name) || meta[1] > (REC_DIR | 077) || ((meta[1] & REC_DIR) && meta[2]) ||
            meta[2] > FS_FILE_MAX || meta[2] > len - at) goto bad;
        int dir = (meta[1] & REC_DIR) != 0;
        uint8_t *data = dir ? NULL : kmalloc(meta[2] ? meta[2] : 1);
        if (!dir && !data) goto bad;
        if (meta[2]) memcpy(data, in + at, meta[2]);
        at += meta[2];
        memcpy(files[i].name, name, sizeof(name));
        files[i].dir = (uint8_t)dir;
        files[i].data = data;
        files[i].uid = meta[0];
        files[i].mode = meta[1] & 077;
        files[i].size = meta[2];
        files[i].used = 1;
    }
    if (at != len) goto bad;
    for (uint32_t i = 0; i < n; i++) {
        struct file *parent;
        if (walk(files[i].name, 0, &parent)) goto bad;      /* dossier parent absent */
    }
    return 1;
bad:
    for (int i = 0; i < FS_MAX_FILES; i++)
        if (files[i].used) kfree(files[i].data);
    memset(files, 0, sizeof(files));
    return 0;
}

const char *fs_strerror(int err) {
    switch (err) {
    case FS_ENAME:   return "nom invalide (a-z A-Z 0-9 . - _, 23 caractères max, chemin de 63)";
    case FS_ENOENT:  return "fichier introuvable";
    case FS_EFULL:   return "trop de fichiers (12 par utilisateur)";
    case FS_ETOOBIG: return "fichier trop gros (4096 octets max)";
    case FS_ENOMEM:  return "mémoire insuffisante";
    case FS_EISDIR:  return "c'est un dossier";
    case FS_ENOTDIR: return "ce n'est pas un dossier";
    case FS_ENOTEMPTY: return "le dossier n'est pas vide";
    case FS_EEXIST:  return "ce nom existe déjà";
    case FS_EPERM:   return "permission refusée";
    default:         return "erreur";
    }
}
