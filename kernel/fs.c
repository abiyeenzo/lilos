#include "lilos.h"

/* Systeme de fichiers en RAM : table plate de fichiers, donnees sur le heap.
 * Chaque fichier a un proprietaire et des droits (lecture 4, ecriture 2) pour
 * le proprietaire et pour les autres. root (uid 0) passe outre. */

struct file {
    char     name[FS_NAME_MAX];
    uint8_t *data;
    uint32_t size, uid;
    uint8_t  mode;                  /* (proprietaire << 3) | autres */
    int      used;
};

static struct file files[FS_MAX_FILES];
uint32_t fs_changes;

static int valid_name(const char *n) {
    size_t len = strlen(n);
    if (len == 0 || len >= FS_NAME_MAX) return 0;
    for (; *n; n++) {
        char c = *n;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_'))
            return 0;
    }
    return 1;
}

static struct file *find(const char *name) {
    for (int i = 0; i < FS_MAX_FILES; i++)
        if (files[i].used && !strcmp(files[i].name, name))
            return &files[i];
    return NULL;
}

static int may(const struct file *f, uint32_t uid, int want) {
    if (uid == 0) return 1;
    int bits = f->uid == uid ? (f->mode >> 3) & 7 : f->mode & 7;
    return (bits & want) == want;
}

int fs_write(const char *name, const void *data, uint32_t len, int append, uint32_t uid) {
    if (!valid_name(name)) return FS_ENAME;
    if (len > FS_FILE_MAX) return FS_ETOOBIG;

    struct file *f = find(name);
    if (f && !may(f, uid, 2)) return FS_EPERM;
    uint32_t old = f ? f->size : 0;
    uint32_t total = append ? old + len : len;
    if (total > FS_FILE_MAX) return FS_ETOOBIG;

    if (!f) {
        int count = 0, own = 0;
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
    }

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
    }
    strncpy(f->name, name, FS_NAME_MAX - 1);
    f->name[FS_NAME_MAX - 1] = 0;
    f->data = buf;
    f->size = total;
    f->used = 1;
    fs_changes++;
    return FS_OK;
}

int fs_read(const char *name, const uint8_t **data, uint32_t *len, uint32_t uid) {
    struct file *f = find(name);
    if (!f) return FS_ENOENT;
    if (!may(f, uid, 4)) return FS_EPERM;
    *data = f->data;
    *len = f->size;
    return FS_OK;
}

int fs_remove(const char *name, uint32_t uid) {
    struct file *f = find(name);
    if (!f) return FS_ENOENT;
    if (uid != 0 && f->uid != uid) return FS_EPERM;
    kfree(f->data);
    memset(f, 0, sizeof(*f));
    fs_changes++;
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
    struct file *f = find(name);
    if (!f) return FS_ENOENT;
    if (uid != 0 && f->uid != uid) return FS_EPERM;
    f->mode = mode & 077;
    fs_changes++;
    return FS_OK;
}

int fs_chown(const char *name, uint32_t new_uid, uint32_t uid) {
    struct file *f = find(name);
    if (!f) return FS_ENOENT;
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
            return 1;
        }
    }
    return 0;
}

/* Supprime tous les fichiers d'un utilisateur (suppression de compte). */
void fs_remove_owned_by(uint32_t uid) {
    for (int i = 0; i < FS_MAX_FILES; i++) {
        if (files[i].used && files[i].uid == uid) {
            kfree(files[i].data);
            memset(&files[i], 0, sizeof(files[i]));
            fs_changes++;
        }
    }
}

/* --- copie sur disque : nombre, puis pour chaque fichier nom, uid, droits, taille, donnees --- */

#define REC_HEAD (FS_NAME_MAX + 12)

uint32_t fs_export(uint8_t *out, uint32_t max) {
    uint32_t n = 0, at = 4;
    for (int i = 0; i < FS_MAX_FILES; i++) {
        const struct file *f = &files[i];
        if (!f->used || at + REC_HEAD + f->size > max) continue;
        uint32_t meta[3] = { f->uid, f->mode, f->size };
        memset(out + at, 0, FS_NAME_MAX);
        memcpy(out + at, f->name, strlen(f->name));
        memcpy(out + at + FS_NAME_MAX, meta, sizeof(meta));
        memcpy(out + at + REC_HEAD, f->data, f->size);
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

    for (uint32_t i = 0; i < n; i++) {
        uint32_t meta[3];
        char name[FS_NAME_MAX];
        if (len - at < REC_HEAD) goto bad;
        memcpy(name, in + at, FS_NAME_MAX);
        memcpy(meta, in + at + FS_NAME_MAX, sizeof(meta));
        at += REC_HEAD;
        if (name[FS_NAME_MAX - 1] || !valid_name(name) || find(name) ||
            meta[1] > 077 || meta[2] > FS_FILE_MAX || meta[2] > len - at) goto bad;
        uint8_t *data = kmalloc(meta[2] ? meta[2] : 1);
        if (!data) goto bad;
        memcpy(data, in + at, meta[2]);
        at += meta[2];
        strncpy(files[i].name, name, FS_NAME_MAX - 1);
        files[i].data = data;
        files[i].uid = meta[0];
        files[i].mode = (uint8_t)meta[1];
        files[i].size = meta[2];
        files[i].used = 1;
    }
    if (at == len) return 1;
bad:
    for (int i = 0; i < FS_MAX_FILES; i++)
        if (files[i].used) kfree(files[i].data);
    memset(files, 0, sizeof(files));
    return 0;
}

const char *fs_strerror(int err) {
    switch (err) {
    case FS_ENAME:   return "nom invalide (a-z A-Z 0-9 . - _, 23 caractères max)";
    case FS_ENOENT:  return "fichier introuvable";
    case FS_EFULL:   return "trop de fichiers (12 par utilisateur)";
    case FS_ETOOBIG: return "fichier trop gros (4096 octets max)";
    case FS_ENOMEM:  return "mémoire insuffisante";
    case FS_EPERM:   return "permission refusée";
    default:         return "erreur";
    }
}
