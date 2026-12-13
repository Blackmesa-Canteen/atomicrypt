# wordlist.txt

`wordlist.txt` is the subset of the EFF Large Wordlist for Passphrases
(<https://www.eff.org/dice>, file `eff_large_wordlist.txt`, 2016) whose words
consist only of the layout-stable letters `bcdefghjknprstuvx` (see
`secret.Alphabet`): 408 words, about 8.67 bits each.

The EFF wordlists are licensed under the Creative Commons Attribution 3.0
United States License (CC BY 3.0 US),
<https://creativecommons.org/licenses/by/3.0/us/>. Attribution: Electronic
Frontier Foundation. Modification: filtered to the letters above.

Regenerate:

    curl -sfLO https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt
    awk '{print $2}' eff_large_wordlist.txt | grep -E '^[bcdefghjknprstuvx]+$' | sort -u > wordlist.txt
