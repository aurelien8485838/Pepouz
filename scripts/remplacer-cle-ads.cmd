@echo off
rem Cree une nouvelle cle de filtres et signe le mandat qui revoque l ancienne.
cd /d "%~dp0.."
python scripts\renew-ads-mandate.py rotate %*
pause
