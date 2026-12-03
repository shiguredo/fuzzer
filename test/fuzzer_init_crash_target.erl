%% init/0 が例外を送出する target。
%%
%% 初期化の失敗を、ワーカープロセスの死ではなくクラッシュレポートとして
%% 残せることを確認する。
-module(fuzzer_init_crash_target).

-behaviour(fuzzer_target).

-export([init/0, evaluate/1]).


-spec init() -> ok.
init() ->
    erlang:error(init_boom).


-spec evaluate(binary()) -> ok.
evaluate(_Data) ->
    ok.
