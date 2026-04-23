# UnCrackable Android Level 2 — Write-up

> **OWASP MASTG** · Reverse Engineering · JNI · Native Library Analysis

---

## Objectif

Retrouver le secret caché dans une bibliothèque native Android (`.so`) en analysant le code avec JADX et Ghidra, puis le valider dans l'application.

**Secret final :** `Thanks for all the fish`

---

## Outils utilisés

| Outil | Rôle |
|---|---|
| `adb` | Installer l'APK sur l'émulateur |
| BlueStacks (x86_64) | Émulateur Android |
| JADX | Décompiler le code Java de l'APK |
| Ghidra | Analyser la bibliothèque native `libfoo.so` |
| PowerShell | Extraire les fichiers de l'APK |

---

## Partie 1 — Découverte de l'application

### Étape 1 — Installer et lancer l'APK

```bash
adb install UnCrackable-Level2.apk
```

L'application affiche une interface simple : un champ de saisie et un bouton **VERIFY**.

>  **Capture 1 — Interface de l'application au lancement**
<img width="311" height="628" alt="Screenshot 2026-04-22 162201" src="https://github.com/user-attachments/assets/d7661b91-c7fc-4cf4-8762-b35f47ab5237" />

---

### Étape 2 — Tester des valeurs incorrectes

Saisies testées : `test`, `1234`, `hello`, `android`

Résultat : message d'erreur **"Nope... That's not it. Try again."**

>  **Capture 2 — Message d'erreur après saisie incorrecte**

<img width="339" height="678" alt="Screenshot 2026-04-22 162233" src="https://github.com/user-attachments/assets/3a7b3cc5-e08d-4e42-8bae-12d24afa4e65" />

Cette étape confirme qu'une comparaison avec un secret précis a lieu dans l'application.

---

## Partie 2 — Analyse Java avec JADX

### Étape 3 — Ouvrir l'APK dans JADX

```bash
jadx-gui UnCrackable-Level2.apk
```

Navigation : `sg.vantagepoint.uncrackable2 → MainActivity`

La méthode de vérification passe la saisie utilisateur à un objet `CodeCheck`.

>  **Capture 3 — MainActivity dans JADX**
<img width="1362" height="868" alt="Screenshot 2026-04-22 162501" src="https://github.com/user-attachments/assets/287068bd-2e4d-4ff6-929a-998a49bec851" />

---

### Étape 4 — Analyser la classe CodeCheck

Navigation : `sg.vantagepoint.uncrackable2 → CodeCheck`

Code observé :

```java
static {
    System.loadLibrary("foo");  // charge libfoo.so au démarrage
}

public native boolean bar(String s);  // corps de la méthode dans le .so
```

Le mot-clé `native` signifie que la logique de vérification **n'est pas dans le code Java**. Elle se trouve dans `libfoo.so`.

> 📸 **Capture 4 — Classe CodeCheck dans JADX (System.loadLibrary + native)**

<img width="820" height="491" alt="Screenshot 2026-04-22 165110" src="https://github.com/user-attachments/assets/bbde8d57-7a41-4449-90bd-b84351854775" />

---

## Partie 3 — Extraction de libfoo.so

### Étape 5 — Extraire la bibliothèque native

Un APK est une archive ZIP. Extraction sous Windows (PowerShell) :

```powershell
Rename-Item "UnCrackable-Level2.apk" "UnCrackable-Level2.zip"
Expand-Archive -Path "UnCrackable-Level2.zip" -DestinationPath "out"
```

Dossiers disponibles dans `out\lib\` :

```
arm64-v8a\
armeabi-v7a\
x86\
x86_64\        ← architecture BlueStacks
```

Fichier cible :

```
out\lib\x86_64\libfoo.so
```

>  **Capture 5 — Dossiers lib dans l'APK extrait**
<img width="960" height="418" alt="Screenshot 2026-04-22 165358" src="https://github.com/user-attachments/assets/314cfd25-3656-4475-99d2-fc2c95a50493" />

---

## Partie 4 — Analyse dans Ghidra

### Étape 6 — Importer libfoo.so

1. `File → New Project` → Non-Shared → nom du projet
2. `File → Import File` → sélectionner `libfoo.so`
3. Accepter l'analyse automatique → **Analyze**
4. Attendre la fin de l'analyse

>  **Capture 6 — Ghidra après import et analyse de libfoo.so**
<img width="1919" height="980" alt="Screenshot 2026-04-22 155112" src="https://github.com/user-attachments/assets/288ac3e0-8b7d-493a-9b70-064f9717f22d" />


---

### Étape 7 — Localiser la fonction JNI

Dans **Symbol Tree → Functions**, recherche du terme `bar`.

Fonction trouvée :

```
Java_sg_vantagepoint_uncrackable2_CodeCheck_bar
```

Convention JNI : `Java_[package]_[classe]_[méthode]`

>  **Capture 7 — Fonction JNI dans le Symbol Tree de Ghidra**
<img width="1363" height="709" alt="Screenshot 2026-04-22 161536" src="https://github.com/user-attachments/assets/4949c24a-d991-4bc9-8c2c-d47bd4a13507" />


---

## Partie 5 — Lecture du pseudo-code

### Étape 8 — Ouvrir le décompilateur

Double-clic sur la fonction → panneau **Decompiler** activé (`Window → Decompiler`).

---

## Partie 6 — Comprendre la comparaison avec strncmp

### Étape 9 — Lire le pseudo-code de la fonction native

Pseudo-code complet observé dans Ghidra :

```c
undefined4 Java_sg_vantagepoint_uncrackable2_CodeCheck_bar(
    int *param_1, undefined4 param_2, undefined4 param_3)
{
    char *__s1;
    int iVar1;
    undefined4 uVar2;
    int in_GS_OFFSET;
    char local_30 [24];
    int local_18;

    local_18 = *(int *)(in_GS_OFFSET + 0x14);
    if (DAT_00014008 == '\x01') {
        builtin_strncpy(local_30,"Thanks for all the fish",0x18);  // ← secret
        __s1 = (char *)(**(code **)(*param_1 + 0x2e0))(param_1,param_3,0);
        iVar1 = (**(code **)(*param_1 + 0x2ac))(param_1,param_3);
        if (iVar1 == 0x17) {                        // longueur = 23
            iVar1 = strncmp(__s1,local_30,0x17);    // comparaison
            if (iVar1 == 0) {
                uVar2 = 1;                          // succès
                goto LAB_00011009;
            }
        }
    }
    uVar2 = 0;                                      // échec
LAB_00011009:
    if (*(int *)(in_GS_OFFSET + 0x14) == local_18) {
        return uVar2;
    }
    __stack_chk_fail();
}
```

Points clés :
- `0x17` = 23 → longueur exacte du secret
- `strncmp` retourne `0` si les deux chaînes sont identiques → succès
- Le secret est copié en clair dans `local_30` via `builtin_strncpy`

> 📸 **Capture 8 — Pseudo-code Ghidra avec strncmp et secret en clair (ligne surlignée)**

La chaîne secrète est ici stockée **en clair** directement dans le binaire.

---

### Étape 10 — Secret identifié

La chaîne comparée est visible directement à la ligne 15 du pseudo-code :

```
"Thanks for all the fish"
```

> **Note :** Dans certaines versions du binaire, la chaîne peut être stockée en hexadécimal inversé. Dans ce cas le décodage suivant s'applique :
>
> ```python
> hex_data = "6873696620656874206c6c6120726f6620736b6e616854"
> s = bytes.fromhex(hex_data).decode("ascii")
> print(s[::-1])  # → Thanks for all the fish
> ```

---

## Partie 7 — Décoder le secret (cas général)

### Étape 11 — Convertir l'hexadécimal en ASCII

```python
hex_data = "6873696620656874206c6c6120726f6620736b6e616854"
print(bytes.fromhex(hex_data).decode("ascii"))
# → hsif eht lla rof sknahT
```

>  **Capture 9 — Décodage hexadécimal dans Python**


### Étape 12 — Inverser la chaîne

```python
s = "hsif eht lla rof sknahT"
print(s[::-1])
# → Thanks for all the fish
```

>  **Capture 10 — Inversion de la chaîne dans Python**

---

## Partie 8 — Validation finale

### Étape 13 — Tester le secret dans l'application

Saisie dans le champ texte :

```
Thanks for all the fish
```

Résultat : **SUCCESS **

>  **Capture 11 — Message de succès dans l'application**

<img width="343" height="566" alt="Screenshot 2026-04-22 161501" src="https://github.com/user-attachments/assets/15dfc89d-2632-48b7-9153-c2bd10d35b2b" />

---

## Schéma du flux d'analyse

```
MainActivity (Java)
    └─→ CodeCheck.bar(userInput)
            └─→ System.loadLibrary("foo")  →  libfoo.so
                    └─→ JNI: Java_..._CodeCheck_bar()
                            └─→ strncmp(input, "Thanks for all the fish", 23)
                                    └─→ return 1 (succès) ou 0 (échec)
```

---

## Conclusion

Ce lab illustre une technique courante en sécurité mobile : **déplacer la logique sensible du code Java vers une bibliothèque native compilée**. Cela rend l'analyse plus difficile, mais pas impossible.

Méthode appliquée :
1. Observer le comportement de l'application
2. Suivre la donnée saisie par l'utilisateur dans JADX
3. Repérer `System.loadLibrary` et la méthode `native`
4. Extraire le fichier `.so` depuis l'APK
5. Ouvrir le `.so` dans Ghidra et analyser la fonction JNI
6. Repérer `strncmp` et la chaîne de référence
7. Valider le secret dans l'application

---

## Références

- [OWASP MASTG](https://mas.owasp.org/MASTG/)
- [UnCrackable Apps — GitHub](https://github.com/OWASP/owasp-mastg/tree/master/Crackmes)
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra/releases)
- [JADX](https://github.com/skylot/jadx)
