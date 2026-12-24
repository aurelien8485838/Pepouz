@echo off
rem Signe un nouveau mandat Ads. Aucun fichier prive n'est copie ni envoye.
cd /d "%~dp0.."
python scripts\renew-ads-mandate.py sign %*
pause
