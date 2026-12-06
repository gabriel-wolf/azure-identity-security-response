import azure.functions as func

from functions.account_manager import bp as account_bp
from functions.vip_logic import bp as vip_logic_bp

app = func.FunctionApp()

app.register_functions(account_bp)
app.register_functions(vip_logic_bp)
